from datetime import UTC, datetime, timedelta

import pytest

from app import nvd
from tests.samples import nvd_cve


def test_build_url_without_since_has_no_date_range():
    url = nvd.build_url(0)
    assert url.startswith(nvd.API_URL + "?hasKev&")
    assert "startIndex=0" in url
    assert "lastMod" not in url


def test_build_url_with_since_adds_date_range():
    since = datetime(2026, 11, 27, tzinfo=UTC)
    until = datetime(2026, 12, 4, 12, 30, tzinfo=UTC)
    url = nvd.build_url(2000, since, until)
    assert "startIndex=2000" in url
    assert "lastModStartDate=2026-11-27T00:00:00.000" in url
    assert "lastModEndDate=2026-12-04T12:30:00.000" in url


def test_build_url_rejects_window_over_120_days():
    until = datetime(2026, 12, 4, tzinfo=UTC)
    with pytest.raises(ValueError):
        nvd.build_url(0, until - timedelta(days=121), until)


def test_fetch_reads_all_pages_and_waits_between_them():
    pages_by_start = {
        0: {"totalResults": 3, "vulnerabilities": [nvd_cve("CVE-2020-0001"), nvd_cve("CVE-2020-0002")]},
        2: {"totalResults": 3, "vulnerabilities": [nvd_cve("CVE-2020-0003")]},
    }
    waits = []

    def fake_get(url):
        start = int(url.split("startIndex=")[1].split("&")[0])
        return pages_by_start[start]

    raw = nvd.fetch(get=fake_get, sleep=waits.append)

    assert len(raw["pages"]) == 2
    assert waits == [nvd.REQUEST_DELAY]  # 페이지가 2개이므로 한 번만 쉼


def test_fetch_stops_on_empty_page():
    raw = nvd.fetch(get=lambda url: {"totalResults": 5, "vulnerabilities": []}, sleep=lambda s: None)
    assert len(raw["pages"]) == 1


def test_clean_prefers_primary_metric():
    items, skipped = nvd.clean({"pages": [{"vulnerabilities": [nvd_cve()]}]})
    assert skipped == 0
    assert items == [
        {
            "cveId": "CVE-2020-29583",
            "cvssVersion": "3.1",
            "baseScore": 9.8,
            "severity": "CRITICAL",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "publishedOn": "2020-12-22",
            "modifiedOn": "2025-10-24",
        }
    ]


def test_clean_uses_v2_severity_from_entry_level():
    metrics = {"cvssMetricV2": [{"type": "Primary", "baseSeverity": "high", "cvssData": {"version": "2.0", "baseScore": 7.5}}]}
    items, _ = nvd.clean({"pages": [{"vulnerabilities": [nvd_cve(metrics=metrics)]}]})
    assert items[0]["severity"] == "HIGH"
    assert items[0]["cvssVersion"] == "2.0"


def test_clean_skips_cve_without_score_or_with_bad_id():
    pages = {"vulnerabilities": [nvd_cve(metrics={}), nvd_cve("잘못된 값"), {"cve": "not a dict"}]}
    assert nvd.clean({"pages": [pages]}) == ([], 3)
