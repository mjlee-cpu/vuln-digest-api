import pytest

from app import incidents
from tests.samples import RSS_XML


def test_clean_extracts_item_and_skips_bad_ones():
    raw = {"feeds": [{"source": "example", "url": "x", "xml": RSS_XML}]}
    items, skipped = incidents.clean(raw)
    assert skipped == 2  # 날짜가 잘못된 것, 링크가 http(s)가 아닌 것
    assert items == [
        {
            "url": "https://example.com/news/1",
            "source": "example",
            "title": "Attackers exploit CVE-2026-0001 in the wild",
            "summary": "Details about CVE-2026-0001 and cve-2026-0002. Patch now.",
            "publishedAt": "2026-12-04T01:08:48+00:00",
            "cves": ["CVE-2026-0001", "CVE-2026-0002"],
        }
    ]


def test_clean_truncates_summary():
    long_xml = RSS_XML.replace("Patch now.", "x" * 500)
    items, _ = incidents.clean({"feeds": [{"source": "s", "xml": long_xml}]})
    assert len(items[0]["summary"]) == incidents.SUMMARY_MAX


def test_clean_counts_failed_feed_and_broken_xml():
    raw = {"feeds": [{"source": "a", "error": "TimeoutError: x"}, {"source": "b", "xml": "<rss>"}]}
    assert incidents.clean(raw) == ([], 2)


def test_clean_rejects_xml_entity_expansion():
    bomb = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><rss><channel><item>&a;</item></channel></rss>'
    assert incidents.clean({"feeds": [{"source": "s", "xml": bomb}]}) == ([], 1)


def test_fetch_keeps_going_when_one_feed_fails():
    def fake_get(url):
        if "bad" in url:
            raise TimeoutError("응답없음")
        return "<rss/>"

    raw = incidents.fetch({"good": "https://good.example", "bad": "https://bad.example"}, get=fake_get)
    by_source = {feed["source"]: feed for feed in raw["feeds"]}
    assert by_source["good"]["xml"] == "<rss/>"
    assert by_source["bad"]["error"].startswith("TimeoutError")


def test_fetch_raises_when_all_feeds_fail():
    def broken(url):
        raise TimeoutError("응답없음")

    with pytest.raises(RuntimeError):
        incidents.fetch({"a": "https://a.example"}, get=broken)
