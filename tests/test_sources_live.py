"""실제 외부 서버에 접속해서 응답 형식이 바뀌지 않았는지 확인한다. 평소 pytest에서는 제외된다.

실행: pytest -m external
"""

import pytest

from app import epss, incidents, nvd

pytestmark = pytest.mark.external


def test_live_epss_has_expected_shape():
    items, skipped = epss.clean(epss.fetch(["CVE-2021-44228", "CVE-2020-29583"]))
    assert skipped == 0
    assert {item["cveId"] for item in items} == {"CVE-2021-44228", "CVE-2020-29583"}


def test_live_nvd_first_page_has_expected_shape():
    url = nvd.build_url(0).replace(f"resultsPerPage={nvd.PAGE_SIZE}", "resultsPerPage=5")
    page = nvd.get_page(url)
    items, _ = nvd.clean({"pages": [page]})
    assert page["totalResults"] > 1000  # KEV 건수 (2026-12-04에 1811건)
    assert items
    assert all(0 <= item["baseScore"] <= 10 for item in items)


def test_live_incident_feeds_return_articles():
    items, _ = incidents.clean(incidents.fetch())
    assert len(items) > 10
    assert len({item["source"] for item in items}) >= 2
