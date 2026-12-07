from datetime import date

import pytest
from fastapi.testclient import TestClient

from app import dashboard
from app.main import app
from tests.samples import make_item

client = TestClient(app)

START = date(2026, 12, 1)
END = date(2026, 12, 7)
RANGE = "from=2026-12-01&to=2026-12-07"


def incident(url, published_at, title="기사", cves=()):
    return {
        "url": url,
        "source": "example",
        "title": title,
        "summary": "요약",
        "publishedAt": published_at,
        "cves": list(cves),
    }


@pytest.fixture
def seeded(db, conn):
    """기간(12-01 ~ 12-07) 안팎에 걸친 데이터를 넣는다."""
    db.upsert_items(
        conn,
        [
            make_item("CVE-2026-0001", "2026-11-30"),  # 기간 하루 전
            make_item("CVE-2026-0002", "2026-12-01", knownRansomwareCampaignUse="Known"),  # 시작일
            make_item("CVE-2026-0003", "2026-12-07"),  # 종료일
            make_item("CVE-2026-0004", "2026-12-08"),  # 기간 하루 뒤
            make_item("CVE-2026-0005", "2026-12-03", vendorProject="<script>alert(1)</script>"),
        ],
    )
    db.upsert_cvss(
        conn,
        [
            {"cveId": "CVE-2026-0002", "cvssVersion": "3.1", "baseScore": 9.8, "severity": "CRITICAL",
             "vector": None, "publishedOn": "2026-11-01", "modifiedOn": "2026-11-02"},
            {"cveId": "CVE-2026-0003", "cvssVersion": "3.1", "baseScore": 7.5, "severity": "HIGH",
             "vector": None, "publishedOn": "2026-11-01", "modifiedOn": "2026-11-02"},
        ],
    )
    db.upsert_epss(
        conn,
        [
            {"cveId": "CVE-2026-0002", "epss": 0.2, "percentile": 0.8, "scoredOn": "2026-12-03"},
            {"cveId": "CVE-2026-0003", "epss": 0.9, "percentile": 0.99, "scoredOn": "2026-12-03"},
        ],
    )
    db.upsert_incidents(
        conn,
        [
            incident("https://example.com/in", "2026-12-02T10:00:00+00:00", "<b>안</b> 기사", ["CVE-2026-0002"]),
            incident("https://example.com/out", "2026-12-08T10:00:00+00:00"),
        ],
    )


# ----- 집계 -----


def test_totals_include_start_and_end_dates(conn, seeded):
    totals = dashboard.build(conn, START, END)["totals"]
    assert totals == {"kevAdded": 3, "ransomware": 1, "critical": 1, "incidents": 1}


def test_severity_counts_include_unknown_for_unscored(conn, seeded):
    severity = {row["severity"]: row["count"] for row in dashboard.build(conn, START, END)["severity"]}
    assert severity == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 1}


def test_top_risk_orders_by_epss_with_unscored_last(conn, seeded):
    ids = [row["cveId"] for row in dashboard.build(conn, START, END)["topRisk"]]
    assert ids == ["CVE-2026-0003", "CVE-2026-0002", "CVE-2026-0005"]


def test_incidents_are_filtered_by_published_date(conn, seeded):
    data = dashboard.build(conn, START, END)
    assert [row["url"] for row in data["headlines"]] == ["https://example.com/in"]
    assert data["incidents"] == []  # 헤드라인 3건을 뺀 나머지가 없음


def add_incidents(db, conn, count):
    """기간 안에 기사를 count건 넣는다. 번호가 클수록 최신."""
    db.upsert_incidents(
        conn,
        [incident(f"https://example.com/n{n}", f"2026-12-0{n}T10:00:00+00:00", f"기사 {n}") for n in range(1, count + 1)],
    )


def test_headlines_are_the_newest_three_and_the_rest_go_below(conn, db):
    add_incidents(db, conn, 5)
    data = dashboard.build(conn, START, END)
    assert [row["title"] for row in data["headlines"]] == ["기사 5", "기사 4", "기사 3"]
    assert [row["title"] for row in data["incidents"]] == ["기사 2", "기사 1"]


def test_kev_highlight_is_newest_critical_even_if_a_newer_non_critical_exists(conn, seeded):
    highlight = dashboard.build(conn, START, END)["kevHighlight"]
    assert highlight["cveId"] == "CVE-2026-0002"  # 12-01 CRITICAL이 12-07 HIGH보다 우선
    assert highlight["severity"] == "CRITICAL"


def test_kev_highlight_picks_the_newest_among_criticals(conn, db, seeded):
    db.upsert_items(conn, [make_item("CVE-2026-0006", "2026-12-05")])
    db.upsert_cvss(
        conn,
        [{"cveId": "CVE-2026-0006", "cvssVersion": "3.1", "baseScore": 9.1, "severity": "CRITICAL",
          "vector": None, "publishedOn": None, "modifiedOn": None}],
    )
    assert dashboard.build(conn, START, END)["kevHighlight"]["cveId"] == "CVE-2026-0006"


def test_kev_highlight_falls_back_to_newest_when_no_critical(conn, seeded):
    highlight = dashboard.build(conn, date(2026, 12, 2), END)["kevHighlight"]
    assert highlight["cveId"] == "CVE-2026-0003"  # 기간 안에 CRITICAL이 없으면 가장 최근 것


def test_empty_range_returns_zeros_not_errors(conn, seeded):
    data = dashboard.build(conn, date(2020, 1, 1), date(2020, 1, 7))
    assert data["totals"] == {"kevAdded": 0, "ransomware": 0, "critical": 0, "incidents": 0}
    assert data["vendors"] == data["topRisk"] == data["incidents"] == data["headlines"] == []
    assert data["kevHighlight"] is None


def test_first_date_is_the_earliest_added_on(conn, seeded):
    assert dashboard.first_date(conn) == date(2026, 11, 30)


def test_first_date_is_none_without_data(conn):
    assert dashboard.first_date(conn) is None


# ----- 지금 주목받는 취약점 -----


def add_scored(db, conn, cve_id, added_on, cvss, epss, **raw_overrides):
    """KEV 항목과 점수를 같이 넣는다."""
    db.upsert_items(conn, [make_item(cve_id, added_on, **raw_overrides)])
    db.upsert_cvss(
        conn,
        [{"cveId": cve_id, "cvssVersion": "3.1", "baseScore": cvss, "severity": "CRITICAL" if cvss >= 9 else "HIGH",
          "vector": None, "publishedOn": None, "modifiedOn": None}],
    )
    db.upsert_epss(conn, [{"cveId": cve_id, "epss": epss, "percentile": 0.99, "scoredOn": "2026-12-03"}])


def mention(db, conn, url, published_at, cves, title="기사"):
    db.upsert_incidents(conn, [incident(url, published_at, title, cves)])


def hot_ids(conn, start=START, end=END):
    return [row["cveId"] for row in dashboard.build(conn, start, end)["hot"]]


def test_hot_requires_both_high_cvss_and_high_epss(conn, db):
    add_scored(db, conn, "CVE-2026-1001", "2026-12-02", 9.8, 0.95)  # 둘 다 충족
    add_scored(db, conn, "CVE-2026-1002", "2026-12-02", 9.8, 0.5)  # EPSS 부족
    add_scored(db, conn, "CVE-2026-1003", "2026-12-02", 8.0, 0.99)  # CVSS 부족
    assert hot_ids(conn) == ["CVE-2026-1001"]


def test_hot_boundaries_are_inclusive(conn, db):
    add_scored(db, conn, "CVE-2026-1001", "2026-12-02", 9.0, 0.9)
    assert hot_ids(conn) == ["CVE-2026-1001"]


def test_hot_orders_by_mentions_then_newest(conn, db):
    add_scored(db, conn, "CVE-2026-1001", "2026-12-02", 9.8, 0.95)
    add_scored(db, conn, "CVE-2026-1002", "2026-12-03", 9.8, 0.95)
    add_scored(db, conn, "CVE-2026-1003", "2026-12-04", 9.8, 0.95)
    mention(db, conn, "https://example.com/a", "2026-12-05T10:00:00+00:00", ["CVE-2026-1001"])
    mention(db, conn, "https://example.com/b", "2026-12-05T11:00:00+00:00", ["CVE-2026-1001"])
    mention(db, conn, "https://example.com/c", "2026-12-06T10:00:00+00:00", ["CVE-2026-1002"])
    # 1001: 언급 2건, 1002: 1건, 1003: 0건
    assert hot_ids(conn) == ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"]


def test_hot_breaks_ties_by_newest_kev_date(conn, db):
    add_scored(db, conn, "CVE-2026-1001", "2026-12-02", 9.8, 0.95)
    add_scored(db, conn, "CVE-2026-1002", "2026-12-05", 9.8, 0.95)
    assert hot_ids(conn) == ["CVE-2026-1002", "CVE-2026-1001"]


def test_hot_includes_old_kev_only_when_mentioned_recently(conn, db):
    add_scored(db, conn, "CVE-2021-44228", "2021-12-10", 10.0, 0.99)  # 기간 밖의 오래된 항목
    add_scored(db, conn, "CVE-2021-45046", "2021-12-15", 10.0, 0.99)
    mention(db, conn, "https://example.com/log4j", "2026-12-05T10:00:00+00:00", ["CVE-2021-44228"])
    assert hot_ids(conn) == ["CVE-2021-44228"]  # 뉴스에 다시 나온 항목만 올라옴


def test_hot_counts_only_mentions_in_the_last_seven_days(conn, db):
    add_scored(db, conn, "CVE-2026-1001", "2026-12-02", 9.8, 0.95)
    mention(db, conn, "https://example.com/old", "2026-11-30T23:59:00+00:00", ["CVE-2026-1001"])  # 창 밖
    mention(db, conn, "https://example.com/in", "2026-12-01T00:00:00+00:00", ["CVE-2026-1001"])  # 창 안 (12-01 ~ 12-07)
    row = dashboard.build(conn, START, END)["hot"][0]
    assert row["mentions"] == 1
    assert [a["url"] for a in row["articles"]] == ["https://example.com/in"]


def test_hot_shows_at_most_three_newest_articles_and_limits_rows(conn, db):
    add_scored(db, conn, "CVE-2026-1001", "2026-12-02", 9.8, 0.95)
    for day in range(1, 6):
        mention(db, conn, f"https://example.com/n{day}", f"2026-12-0{day}T10:00:00+00:00", ["CVE-2026-1001"], f"기사 {day}")
    row = dashboard.build(conn, START, END)["hot"][0]
    assert row["mentions"] == 5
    assert [a["title"] for a in row["articles"]] == ["기사 5", "기사 4", "기사 3"]

    for n in range(2, 9):
        add_scored(db, conn, f"CVE-2026-100{n}", "2026-12-02", 9.8, 0.95)
    assert len(hot_ids(conn)) == dashboard.HOT_LIMIT


def test_hot_is_empty_without_candidates(conn):
    assert hot_ids(conn) == []


def test_render_hot_panel_shows_mentions_and_links(conn, db):
    add_scored(db, conn, "CVE-2026-1001", "2026-12-02", 9.8, 0.95, knownRansomwareCampaignUse="Known")
    mention(db, conn, "https://example.com/hot", "2026-12-05T10:00:00+00:00", ["CVE-2026-1001"], "큰 사고 기사")
    page = dashboard.render(dashboard.build(conn, START, END), today=END)
    assert "뉴스 1건 언급" in page
    assert 'href="https://example.com/hot"' in page
    assert 'href="https://nvd.nist.gov/vuln/detail/CVE-2026-1001"' in page
    assert "큰 사고 기사" in page
    assert "랜섬웨어 연관" in page


def test_render_hot_panel_without_mentions_says_so(conn, db):
    add_scored(db, conn, "CVE-2026-1001", "2026-12-02", 9.8, 0.95)
    page = dashboard.render(dashboard.build(conn, START, END), today=END)
    assert "최근 7일 뉴스 언급 없음" in page


def test_render_hot_panel_empty_message(conn):
    page = dashboard.render(dashboard.build(conn, START, END), today=END)
    assert "조건에 맞는 취약점이 없습니다" in page


# ----- 화면 -----


def render_html(conn, report=False):
    data = dashboard.build(conn, START, END)
    return dashboard.render(data, today=END, first=dashboard.first_date(conn), report=report)


def test_render_escapes_untrusted_text(conn, seeded):
    page = render_html(conn)
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<script>alert(1)</script>" not in page
    assert "&lt;b&gt;안&lt;/b&gt; 기사" in page


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://example.com/a", "https://example.com/a"),
        ("http://example.com/a", "http://example.com/a"),
        ("javascript:alert(1)", "#"),
        ("JaVaScRiPt:alert(1)", "#"),
        ("data:text/html,<script>alert(1)</script>", "#"),
        ("//example.com/a", "#"),
        ("", "#"),
    ],
)
def test_safe_url_allows_only_http_and_https(url, expected):
    assert dashboard._safe_url(url) == expected


def test_render_neutralizes_non_http_links_already_in_db():
    bad_incident = {"source": "s", "title": "t", "url": "javascript:alert(1)",
                    "publishedAt": "2026-12-02T10:00:00+00:00", "cves": []}
    data = {
        "range": {"from": "2026-12-01", "to": "2026-12-07", "days": 7},
        "totals": {"kevAdded": 0, "ransomware": 0, "critical": 0, "incidents": 1},
        "severity": [], "vendors": [], "topRisk": [], "kevHighlight": None,
        "headlines": [bad_incident],
        "incidents": [bad_incident],
        "hot": [{"cveId": "CVE-2026-0001", "vendor": "v", "product": "p", "name": "n", "addedOn": "2026-12-01",
                 "ransomwareUse": False, "cvssScore": 9.8, "severity": "CRITICAL", "epss": 0.95, "mentions": 1,
                 "articles": [{"title": "t", "url": "javascript:alert(1)"}]}],
    }
    page = dashboard.render(data, today=END, report=True)
    assert "javascript:" not in page
    assert page.count('href="#"') == 3  # 헤드라인, 주목받는 취약점의 기사, 아래 표 모두


def test_render_puts_headlines_first_then_counts_then_kev_preview(conn, seeded):
    page = render_html(conn)
    order = [
        page.index("주요 보안사고 헤드라인"),
        page.index('class="cards"'),
        page.index("지금 주목받는 취약점"),
        page.index("KEV 미리보기"),
        page.index("악용 가능성(EPSS) 상위"),
        page.index("심각도 분포"),
        page.index("보안사고 기사 (헤드라인 외"),
    ]
    assert order == sorted(order)


def test_render_has_no_daily_count_chart(conn, seeded):
    assert "KEV 추가 건수" not in render_html(conn)


def test_headline_title_links_to_the_article(conn, seeded):
    page = render_html(conn)
    assert 'href="https://example.com/in" target="_blank" rel="noopener noreferrer"' in page


def test_kev_preview_links_to_nvd_and_shows_the_headline(conn, seeded):
    page = render_html(conn)
    assert 'href="https://nvd.nist.gov/vuln/detail/CVE-2026-0002"' in page
    assert "Zyxel Multiple Products Use of Hard-Coded Credentials Vulnerability" in page
    assert "랜섬웨어 연관" in page  # CVE-2026-0002는 랜섬웨어 연관 표시


def test_kev_preview_truncates_long_description(conn, db):
    db.upsert_items(conn, [make_item("CVE-2026-0009", "2026-12-02", shortDescription="가" * 300)])
    page = render_html(conn)
    assert "가" * dashboard.PREVIEW_CHARS + "…" in page
    assert "가" * (dashboard.PREVIEW_CHARS + 1) not in page


def test_render_without_headlines_or_kev_shows_messages(conn):
    page = render_html(conn)
    assert "해당 기간에 보안사고 기사가 없습니다." in page
    assert "나머지 기사가 없습니다." in page


def test_report_mode_hides_the_date_form(conn, seeded):
    assert "<form" in render_html(conn)
    assert "<form" not in render_html(conn, report=True)


def test_render_empty_data_shows_message(conn):
    page = render_html(conn)
    assert "해당 기간에 데이터가 없습니다." in page


# ----- 경로 -----


def test_api_returns_json(seeded):
    response = client.get(f"/api/dashboard?{RANGE}")
    assert response.status_code == 200
    body = response.json()
    assert body["range"] == {"from": "2026-12-01", "to": "2026-12-07", "days": 7}
    assert body["totals"]["kevAdded"] == 3
    assert [row["url"] for row in body["headlines"]] == ["https://example.com/in"]
    assert body["kevHighlight"]["cveId"] == "CVE-2026-0002"
    assert body["hot"] == []  # 시험 데이터에는 CVSS 9.0 이상이면서 EPSS 90% 이상인 항목이 없음


def test_page_returns_html(seeded):
    response = client.get(f"/dashboard?{RANGE}")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "KEV 추가" in response.text
    assert "<form" in response.text


def test_page_report_mode_has_no_form(seeded):
    assert "<form" not in client.get(f"/dashboard?{RANGE}&report=true").text


@pytest.mark.usefixtures("conn")
def test_page_without_params_uses_default_range():
    response = client.get("/dashboard")
    assert response.status_code == 200


@pytest.mark.usefixtures("conn")
@pytest.mark.parametrize(
    "query",
    [
        "from=2026-12-07&to=2026-12-01",  # 시작이 끝보다 늦음
        "from=2000-01-01&to=2026-12-01",  # 3660일 초과
        "from=not-a-date&to=2026-12-01",  # 날짜 형식 아님
    ],
)
def test_invalid_range_is_rejected(query):
    assert client.get(f"/api/dashboard?{query}").status_code == 422
    assert client.get(f"/dashboard?{query}").status_code == 422
