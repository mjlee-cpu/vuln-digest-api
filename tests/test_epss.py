from app import epss
from tests.samples import EPSS_PAGE


def test_fetch_splits_ids_into_batches():
    urls = []

    def fake_get(url):
        urls.append(url)
        return {"data": []}

    ids = [f"CVE-2021-{n:04d}" for n in range(1000, 1250)]
    raw = epss.fetch(ids, get=fake_get)

    assert len(urls) == 3  # 250개를 100개씩
    assert len(raw["pages"]) == 3
    assert all(url.startswith(epss.API_URL + "?cve=CVE-2021-") for url in urls)


def test_fetch_with_no_ids_makes_no_calls():
    assert epss.fetch([], get=lambda url: 1 / 0) == {"pages": []}


def test_clean_converts_numbers_and_skips_invalid_rows():
    items, skipped = epss.clean({"pages": [EPSS_PAGE]})
    assert skipped == 1
    assert items == [
        {"cveId": "CVE-2020-29583", "epss": 0.90049, "percentile": 0.99794, "scoredOn": "2026-12-03"}
    ]


def test_clean_skips_out_of_range_scores():
    page = {"data": [{"cve": "CVE-2020-29583", "epss": "1.5", "percentile": "0.5", "date": "2026-12-03"}]}
    assert epss.clean({"pages": [page]}) == ([], 1)


def test_clean_keeps_last_value_for_duplicate_cve():
    row = {"cve": "CVE-2020-29583", "percentile": "0.5", "date": "2026-12-03"}
    page = {"data": [dict(row, epss="0.1"), dict(row, epss="0.2")]}
    items, skipped = epss.clean({"pages": [page]})
    assert skipped == 0
    assert [item["epss"] for item in items] == [0.2]
