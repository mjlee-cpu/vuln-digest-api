"""EPSS(악용 가능성 점수) 수집과 정제.

FIRST.org의 공개 API에 CVE 목록을 100개씩 나눠서 물어본다.
"""

from datetime import date

from app import net
from app.cleaner import CVE_ID_PATTERN

SOURCE = "epss"
API_URL = "https://api.first.org/data/v1/epss"
BATCH_SIZE = 100


def fetch(cve_ids, get=net.get_json, batch_size=BATCH_SIZE):
    """CVE 목록의 EPSS를 받는다. API가 준 응답(페이지)을 가공 없이 모아서 돌려준다."""
    ids = sorted(set(cve_ids))
    pages = []
    for start in range(0, len(ids), batch_size):
        batch = ids[start : start + batch_size]
        pages.append(get(f"{API_URL}?cve={','.join(batch)}"))
    return {"pages": pages}


def _clean_row(row):
    try:
        cve_id = str(row["cve"]).strip().upper()
        score = float(row["epss"])
        percentile = float(row["percentile"])
        scored_on = date.fromisoformat(row["date"])
    except (KeyError, TypeError, ValueError):
        return None
    if not CVE_ID_PATTERN.match(cve_id):
        return None
    if not (0 <= score <= 1 and 0 <= percentile <= 1):
        return None
    return {
        "cveId": cve_id,
        "epss": score,
        "percentile": percentile,
        "scoredOn": scored_on.isoformat(),
    }


def clean(raw):
    """(정리된 항목 목록, 건너뛴 항목 수)를 돌려준다. 같은 CVE가 여러 번 나오면 마지막 것을 쓴다."""
    by_id = {}
    skipped = 0
    for page in raw.get("pages", []):
        for row in page.get("data", []):
            item = _clean_row(row)
            if item is None:
                skipped += 1
                continue
            by_id[item["cveId"]] = item
    return list(by_id.values()), skipped
