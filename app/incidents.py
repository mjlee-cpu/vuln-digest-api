"""보안 뉴스 피드(RSS)에서 보안사고 기사를 수집하고 정제한다.

저작권을 고려해 제목, 링크, 발행 시각, 짧은 요약(300자)만 저장한다.
"""

import html
import re
from datetime import UTC
from email.utils import parsedate_to_datetime

# 외부 피드를 읽으므로 엔티티 확장 공격을 막는 defusedxml 파서를 쓴다
from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException

from app import net

SOURCE = "incidents"
FEEDS = {
    "cisa-advisories": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    "the-hacker-news": "https://feeds.feedburner.com/TheHackersNews",
    "bleepingcomputer": "https://www.bleepingcomputer.com/feed/",
    "krebsonsecurity": "https://krebsonsecurity.com/feed/",
}
SUMMARY_MAX = 300
CVE_FIND = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
TAG = re.compile(r"<[^>]+>")


def fetch(feeds=None, get=net.get_text):
    """피드마다 받는다. 일부가 실패해도 나머지는 계속하고, 전부 실패하면 예외를 낸다."""
    feeds = FEEDS if feeds is None else feeds
    results = []
    for source, url in feeds.items():
        try:
            results.append({"source": source, "url": url, "xml": get(url)})
        except Exception as error:  # noqa: BLE001  피드 하나의 실패가 전체를 막지 않게 기록만 한다
            results.append({"source": source, "url": url, "error": f"{type(error).__name__}: {error}"})
    if not any("xml" in result for result in results):
        raise RuntimeError("모든 피드 수집에 실패했습니다.")
    return {"feeds": results}


def _plain(text):
    """HTML 태그를 없애고 공백을 정리한다."""
    return " ".join(html.unescape(TAG.sub(" ", text or "")).split())


def _published_at(value):
    try:
        moment = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).isoformat()


def _clean_item(source, node):
    title = _plain(node.findtext("title"))
    url = (node.findtext("link") or "").strip()
    published_at = _published_at(node.findtext("pubDate"))
    if not title or not url.startswith(("http://", "https://")) or published_at is None:
        return None
    description = _plain(node.findtext("description"))
    cves = sorted({match.upper() for match in CVE_FIND.findall(f"{title} {description}")})
    return {
        "url": url,
        "source": source,
        "title": title,
        "summary": description[:SUMMARY_MAX],
        "publishedAt": published_at,
        "cves": cves,
    }


def clean(raw):
    """(정리된 항목 목록, 건너뛴 수)를 돌려준다. 실패한 피드와 읽을 수 없는 기사도 건너뛴 수에 들어간다."""
    by_url = {}
    skipped = 0
    for feed in raw.get("feeds", []):
        if "xml" not in feed:
            skipped += 1
            continue
        try:
            root = ET.fromstring(feed["xml"])
        except (ET.ParseError, DefusedXmlException):
            skipped += 1
            continue
        for node in root.iter("item"):
            item = _clean_item(feed["source"], node)
            if item is None:
                skipped += 1
                continue
            by_url[item["url"]] = item
    return list(by_url.values()), skipped
