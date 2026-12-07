"""NVD에서 KEV에 오른 CVE의 심각도(CVSS)를 수집하고 정제한다.

NVD API의 hasKev 옵션을 쓰면 KEV 목록에 있는 CVE만 받을 수 있다.
since를 주면 그 시각 이후에 수정된 것만, 안 주면 전부 받는다.
"""

import time
from datetime import UTC, datetime, timedelta

from app import net
from app.cleaner import CVE_ID_PATTERN

SOURCE = "cvss"
API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000
REQUEST_DELAY = 6  # 초. 키 없이 쓰면 호출 제한이 있어서 페이지 사이에 쉰다
MAX_WINDOW = timedelta(days=120)  # NVD가 허용하는 수정일 조회 기간의 최대치
METRIC_ORDER = ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2")


def _stamp(moment):
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000")


def build_url(start_index, since=None, until=None):
    parts = ["hasKev", f"resultsPerPage={PAGE_SIZE}", f"startIndex={start_index}"]
    if since is not None:
        until = until or datetime.now(UTC)
        if until - since > MAX_WINDOW:
            raise ValueError("NVD는 수정일 조회 기간을 120일까지만 허용합니다.")
        parts += [f"lastModStartDate={_stamp(since)}", f"lastModEndDate={_stamp(until)}"]
    return f"{API_URL}?{'&'.join(parts)}"


def get_page(url):
    return net.get_json(url, timeout=120)


def fetch(since=None, until=None, get=get_page, sleep=time.sleep):
    """페이지를 끝까지 받아서 응답을 가공 없이 모아 돌려준다."""
    pages = []
    start = 0
    while True:
        page = get(build_url(start, since, until))
        pages.append(page)
        received = len(page.get("vulnerabilities", []))
        start += received
        if received == 0 or start >= page.get("totalResults", 0):
            break
        sleep(REQUEST_DELAY)
    return {"pages": pages}


def pick_metric(metrics):
    """점수 체계 우선순위(3.1, 4.0, 3.0, 2)로 고르고, 같은 체계 안에서는 NVD 평가(Primary)를 먼저 쓴다."""
    for key in METRIC_ORDER:
        entries = metrics.get(key) or []
        primary = [entry for entry in entries if entry.get("type") == "Primary"]
        chosen = primary or entries
        if chosen:
            return chosen[0]
    return None


def _clean_cve(cve):
    if not isinstance(cve, dict):
        return None
    cve_id = str(cve.get("id", "")).strip().upper()
    if not CVE_ID_PATTERN.match(cve_id):
        return None
    entry = pick_metric(cve.get("metrics") or {})
    if entry is None:
        return None
    data = entry.get("cvssData") or {}
    score = data.get("baseScore")
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 10:
        return None
    severity = data.get("baseSeverity") or entry.get("baseSeverity")
    return {
        "cveId": cve_id,
        "cvssVersion": str(data.get("version", "")),
        "baseScore": float(score),
        "severity": severity.upper() if isinstance(severity, str) else None,
        "vector": data.get("vectorString"),
        "publishedOn": (cve.get("published") or "")[:10] or None,
        "modifiedOn": (cve.get("lastModified") or "")[:10] or None,
    }


def clean(raw):
    """(정리된 항목 목록, 건너뛴 항목 수)를 돌려준다. 점수가 아직 없는 CVE는 건너뛴다."""
    by_id = {}
    skipped = 0
    for page in raw.get("pages", []):
        for entry in page.get("vulnerabilities", []):
            item = _clean_cve(entry.get("cve") if isinstance(entry, dict) else None)
            if item is None:
                skipped += 1
                continue
            by_id[item["cveId"]] = item
    return list(by_id.values()), skipped
