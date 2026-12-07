"""대시보드: 기간을 받아 집계하고(build), 서버에서 HTML로 그린다(render).

차트는 자바스크립트 없이 HTML과 CSS 막대로 그린다.
그래서 화면 캡처(PNG)를 만들 때 그려질 때까지 기다릴 필요가 없고, 외부 사이트를 불러오지 않는다.
"""

import html
from datetime import date, timedelta
from urllib.parse import quote, urlparse

MAX_RANGE_DAYS = 3660
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
SEVERITY_COLORS = {
    "CRITICAL": "#b91c1c",
    "HIGH": "#ea580c",
    "MEDIUM": "#ca8a04",
    "LOW": "#2563eb",
    "UNKNOWN": "#6b7280",
}
TOP_LIMIT = 10
VENDOR_LIMIT = 8
HEADLINE_COUNT = 3  # 맨 위에 보여줄 보안사고 헤드라인 수
PREVIEW_CHARS = 160  # KEV 미리보기 설명 길이
NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/"
HOT_MIN_CVSS = 9.0  # "지금 주목받는 취약점" 후보 조건: CVSS가 이 값 이상
HOT_MIN_EPSS = 0.9  # 그리고 EPSS가 이 값(90%) 이상
HOT_WINDOW_DAYS = 7  # 종료일 포함 최근 7일 동안의 뉴스 언급을 센다
HOT_LIMIT = 5
HOT_ARTICLES = 3  # 항목마다 보여줄 언급 기사 수

SQL_TOTALS = """
SELECT count(*) AS kev_added,
       count(*) FILTER (WHERE v.ransomware_use) AS ransomware,
       count(*) FILTER (WHERE c.severity = 'CRITICAL') AS critical
FROM vulnerabilities v
LEFT JOIN cvss_scores c USING (cve_id)
WHERE v.added_on BETWEEN %(start)s AND %(end)s
"""

SQL_INCIDENT_COUNT = """
SELECT count(*) AS n FROM incidents
WHERE (published_at AT TIME ZONE 'UTC')::date BETWEEN %(start)s AND %(end)s
"""

SQL_SEVERITY = """
SELECT coalesce(c.severity, 'UNKNOWN') AS severity, count(*) AS n
FROM vulnerabilities v
LEFT JOIN cvss_scores c USING (cve_id)
WHERE v.added_on BETWEEN %(start)s AND %(end)s
GROUP BY 1
"""

SQL_VENDORS = """
SELECT vendor, count(*) AS n
FROM vulnerabilities
WHERE added_on BETWEEN %(start)s AND %(end)s
GROUP BY vendor
ORDER BY n DESC, vendor
LIMIT %(limit)s
"""

SQL_TOP_RISK = """
SELECT v.cve_id, v.vendor, v.product, v.name, v.added_on, v.ransomware_use,
       c.base_score, c.severity, e.epss
FROM vulnerabilities v
LEFT JOIN cvss_scores c USING (cve_id)
LEFT JOIN epss_scores e USING (cve_id)
WHERE v.added_on BETWEEN %(start)s AND %(end)s
ORDER BY e.epss DESC NULLS LAST, c.base_score DESC NULLS LAST, v.cve_id
LIMIT %(limit)s
"""

# CRITICAL이 있으면 그중 가장 최근 것, 없으면 그냥 가장 최근 것 1건
SQL_KEV_HIGHLIGHT = """
SELECT v.cve_id, v.vendor, v.product, v.name, v.description, v.added_on, v.ransomware_use,
       c.base_score, c.severity, e.epss
FROM vulnerabilities v
LEFT JOIN cvss_scores c USING (cve_id)
LEFT JOIN epss_scores e USING (cve_id)
WHERE v.added_on BETWEEN %(start)s AND %(end)s
ORDER BY (c.severity = 'CRITICAL') DESC NULLS LAST, v.added_on DESC, c.base_score DESC NULLS LAST, v.cve_id
LIMIT 1
"""

# 후보: KEV 중 CVSS, EPSS 조건을 만족하고 (최근 뉴스에서 언급됐거나 선택한 기간에 KEV에 오른 것)
# 순서: 최근 뉴스 언급이 많은 순, 같으면 KEV 추가일이 최근인 순
SQL_HOT = """
WITH mentions AS (
    SELECT cve AS cve_id,
           count(*) AS n,
           (array_agg(i.title ORDER BY i.published_at DESC))[1:%(articles)s] AS titles,
           (array_agg(i.url ORDER BY i.published_at DESC))[1:%(articles)s] AS urls
    FROM incidents i, unnest(i.cves) AS cve
    WHERE (i.published_at AT TIME ZONE 'UTC')::date BETWEEN %(mention_start)s AND %(end)s
    GROUP BY cve
)
SELECT v.cve_id, v.vendor, v.product, v.name, v.added_on, v.ransomware_use,
       c.base_score, c.severity, e.epss,
       coalesce(m.n, 0) AS mentions, m.titles, m.urls
FROM vulnerabilities v
JOIN cvss_scores c USING (cve_id)
JOIN epss_scores e USING (cve_id)
LEFT JOIN mentions m USING (cve_id)
WHERE c.base_score >= %(min_cvss)s AND e.epss >= %(min_epss)s
  AND (m.n IS NOT NULL OR v.added_on BETWEEN %(start)s AND %(end)s)
ORDER BY coalesce(m.n, 0) DESC, v.added_on DESC, e.epss DESC, v.cve_id
LIMIT %(limit)s
"""

SQL_INCIDENTS = """
SELECT source, title, url, published_at, cves
FROM incidents
WHERE (published_at AT TIME ZONE 'UTC')::date BETWEEN %(start)s AND %(end)s
ORDER BY published_at DESC, url
LIMIT %(limit)s
"""


def first_date(conn):
    """KEV에 올라온 가장 이른 날짜. 데이터가 없으면 None."""
    return conn.execute("SELECT min(added_on) AS first FROM vulnerabilities").fetchone()["first"]


def build(conn, start, end):
    """start, end(포함) 기간을 집계한다. JSON으로 바로 보낼 수 있는 값만 돌려준다."""
    params = {"start": start, "end": end}

    totals = conn.execute(SQL_TOTALS, params).fetchone()
    incident_count = conn.execute(SQL_INCIDENT_COUNT, params).fetchone()["n"]

    severity_counts = {row["severity"]: row["n"] for row in conn.execute(SQL_SEVERITY, params).fetchall()}
    severity = [{"severity": name, "count": severity_counts.get(name, 0)} for name in SEVERITIES]

    vendors = [
        {"vendor": row["vendor"], "count": row["n"]}
        for row in conn.execute(SQL_VENDORS, dict(params, limit=VENDOR_LIMIT)).fetchall()
    ]

    top_risk = [
        {
            "cveId": row["cve_id"],
            "vendor": row["vendor"],
            "product": row["product"],
            "name": row["name"],
            "addedOn": row["added_on"].isoformat(),
            "ransomwareUse": row["ransomware_use"],
            "cvssScore": float(row["base_score"]) if row["base_score"] is not None else None,
            "severity": row["severity"],
            "epss": row["epss"],
        }
        for row in conn.execute(SQL_TOP_RISK, dict(params, limit=TOP_LIMIT)).fetchall()
    ]

    incident_rows = [
        {
            "source": row["source"],
            "title": row["title"],
            "url": row["url"],
            "publishedAt": row["published_at"].isoformat(),
            "cves": row["cves"],
        }
        for row in conn.execute(SQL_INCIDENTS, dict(params, limit=HEADLINE_COUNT + TOP_LIMIT)).fetchall()
    ]
    headlines = incident_rows[:HEADLINE_COUNT]  # 맨 위 헤드라인
    incidents = incident_rows[HEADLINE_COUNT:]  # 나머지는 맨 아래 표

    highlight_row = conn.execute(SQL_KEV_HIGHLIGHT, params).fetchone()
    kev_highlight = (
        {
            "cveId": highlight_row["cve_id"],
            "vendor": highlight_row["vendor"],
            "product": highlight_row["product"],
            "name": highlight_row["name"],
            "description": highlight_row["description"],
            "addedOn": highlight_row["added_on"].isoformat(),
            "ransomwareUse": highlight_row["ransomware_use"],
            "cvssScore": float(highlight_row["base_score"]) if highlight_row["base_score"] is not None else None,
            "severity": highlight_row["severity"],
            "epss": highlight_row["epss"],
        }
        if highlight_row
        else None
    )

    hot_params = dict(
        params,
        mention_start=end - timedelta(days=HOT_WINDOW_DAYS - 1),
        min_cvss=HOT_MIN_CVSS,
        min_epss=HOT_MIN_EPSS,
        articles=HOT_ARTICLES,
        limit=HOT_LIMIT,
    )
    hot = [
        {
            "cveId": row["cve_id"],
            "vendor": row["vendor"],
            "product": row["product"],
            "name": row["name"],
            "addedOn": row["added_on"].isoformat(),
            "ransomwareUse": row["ransomware_use"],
            "cvssScore": float(row["base_score"]),
            "severity": row["severity"],
            "epss": row["epss"],
            "mentions": row["mentions"],
            "articles": [
                {"title": title, "url": url}
                for title, url in zip(row["titles"] or [], row["urls"] or [], strict=True)
            ],
        }
        for row in conn.execute(SQL_HOT, hot_params).fetchall()
    ]

    return {
        "range": {
            "from": start.isoformat(),
            "to": end.isoformat(),
            "days": (end - start).days + 1,
        },
        "totals": {
            "kevAdded": totals["kev_added"],
            "ransomware": totals["ransomware"],
            "critical": totals["critical"],
            "incidents": incident_count,
        },
        "severity": severity,
        "vendors": vendors,
        "topRisk": top_risk,
        "hot": hot,
        "headlines": headlines,
        "kevHighlight": kev_highlight,
        "incidents": incidents,
    }


# ----- 화면 -----

CSS = """
* { box-sizing: border-box; }
body { margin: 0; background: #fff; color: #1c1c1c;
  font-family: "Pretendard", "Noto Sans CJK KR", "Noto Sans KR", "Apple SD Gothic Neo", "Malgun Gothic", "Segoe UI", sans-serif; }
.page { position: relative; overflow: hidden; width: 1200px; margin: 0 auto; padding: 28px 40px 32px; }
.page > * { position: relative; z-index: 1; }
h1 { display: flex; align-items: center; gap: 12px; margin: 0 0 6px; font-size: 34px; font-weight: 800;
  letter-spacing: -0.03em; }
h1::before { content: ""; flex: none; width: 34px; height: 34px; background: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Ccircle cx='12' cy='12' r='12' fill='%230050c8'/%3E%3Cpath d='M6.5 12.5l3.5 3.5 7.5-8' fill='none' stroke='white' stroke-width='2.6' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E") center / contain no-repeat; }
h2 { display: flex; align-items: center; gap: 8px; margin: 0 0 12px; font-size: 18px; font-weight: 800;
  letter-spacing: -0.02em; }
h2::before { content: ""; flex: none; width: 18px; height: 18px; background: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M4 12.5l5 5L20 6.5' fill='none' stroke='%230050c8' stroke-width='3.2' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E") center / contain no-repeat; }
.kicker { color: #0050c8; font-size: 12px; font-weight: 800; letter-spacing: .06em; text-transform: uppercase;
  margin-bottom: 2px; }
.sub { color: #555; font-size: 14px; }
.rule { border: 0; border-top: 1px solid #e3e6ea; margin: 14px 0 18px; }
.controls { display: flex; gap: 12px; align-items: center; flex-wrap: wrap; margin-bottom: 16px; font-size: 14px; }
.controls input, .controls button { font: inherit; padding: 5px 10px; border: 1px solid #d9dde3; border-radius: 8px; background: #fff; }
.controls button { background: #0050c8; border-color: #0050c8; color: #fff; font-weight: 700; }
.controls a { padding: 5px 12px; border: 1px solid #d9dde3; border-radius: 999px; background: #fff;
  color: #1c1c1c; text-decoration: none; }
.cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 14px; }
.card { border-radius: 18px; padding: 18px 20px; }
.card .label { font-size: 15px; font-weight: 800; }
.card .value { font-size: 40px; font-weight: 800; margin-top: 4px; letter-spacing: -0.02em; }
.card.c1 { background: #0050c8; color: #fff; }
.card.c2 { background: #ebebeb; color: #0050c8; }
.card.c2 .value { color: #12254b; }
.card.c3 { background: #12254b; color: #fff; }
.card.c4 { border: 1.5px solid #d9dde3; color: #0050c8; }
.card.c4 .value { color: #1c1c1c; }
.panel { background: #fff; border: 1.5px solid #d9dde3; border-radius: 18px; padding: 18px 22px; margin-bottom: 14px; }
.grid { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; margin-bottom: 14px; }
.grid .panel { margin-bottom: 0; }
.slim { padding: 12px 20px; }
.slim h2 { margin: 0 0 4px; font-size: 15px; }
.slim h2::before { width: 15px; height: 15px; }
.hbar { display: flex; align-items: center; gap: 8px; margin-bottom: 8px; font-size: 13px; }
.hbar .name { width: 120px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.hbar .track { flex: 1; background: #eef0f3; border-radius: 6px; height: 16px; }
.hbar .fill { height: 100%; border-radius: 6px; }
.hbar .n { width: 44px; text-align: right; font-variant-numeric: tabular-nums; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid #e9ecef; vertical-align: top; }
th { color: #6b7280; font-weight: 700; }
.chip { display: inline-block; padding: 1px 8px; border-radius: 999px; color: #fff; font-size: 12px; }
.empty { color: #6b7280; font-size: 13px; padding: 8px 0; }
.headlines { list-style: none; margin: 0; padding: 0; }
.headlines li { display: flex; gap: 10px; align-items: center; padding: 4px 0; border-bottom: 1px solid #e9ecef; }
.headlines li:last-child { border-bottom: 0; }
.rank { flex: none; width: 20px; height: 20px; border-radius: 50%; background: #0050c8; color: #fff;
  font-size: 12px; font-weight: 800; display: flex; align-items: center; justify-content: center; }
.headlines .headline { flex: 1; min-width: 0; font-size: 15px; white-space: nowrap; overflow: hidden;
  text-overflow: ellipsis; }
.headlines .meta { flex: none; margin: 0; font-size: 12px; }
.headline { font-size: 17px; font-weight: 700; color: #1c1c1c; text-decoration: none; }
.headline:hover { text-decoration: underline; }
.meta { color: #6b7280; font-size: 13px; margin-top: 2px; }
.preview { margin: 6px 0 0; font-size: 14px; color: #555; }
.kev-head { display: flex; gap: 8px; align-items: center; }
.hot li { align-items: flex-start; padding: 10px 0; }
.hot .rank { margin-top: 2px; }
.hot-body { flex: 1; min-width: 0; }
.mentions { margin-top: 4px; font-size: 13px; color: #374151; }
.mentions b { color: #0050c8; margin-right: 6px; }
.mentions.none { color: #8a8f98; }
.foot { color: #8a8f98; font-size: 12px; margin-top: 8px; }
a { color: #0050c8; }
"""


def _e(value):
    return html.escape(str(value), quote=True)


def _safe_url(url):
    """http, https 링크만 허용한다. 그 외(javascript: 등)는 '#'로 바꾼다. 수집 단계에서도 거르지만 화면에서 한 번 더 막는다."""
    return url if urlparse(str(url)).scheme.lower() in ("http", "https") else "#"


def _bars(rows, label_key, color=None):
    """가로 막대 목록. rows는 label_key와 count를 가진 dict의 목록."""
    peak = max((row["count"] for row in rows), default=0)
    lines = []
    for row in rows:
        width = (row["count"] / peak * 100) if peak else 0
        fill = color(row) if color else "#0050c8"
        lines.append(
            f'<div class="hbar"><span class="name" title="{_e(row[label_key])}">{_e(row[label_key])}</span>'
            f'<span class="track"><div class="fill" style="width:{width:.1f}%;background:{fill}"></div></span>'
            f'<span class="n">{row["count"]}</span></div>'
        )
    return "".join(lines)


def _severity_chip(severity):
    if not severity:
        return ""
    color = SEVERITY_COLORS.get(severity, SEVERITY_COLORS["UNKNOWN"])
    return f'<span class="chip" style="background:{color}">{_e(severity)}</span>'


def _top_risk_table(rows):
    if not rows:
        return '<div class="empty">해당 기간에 데이터가 없습니다.</div>'
    body = []
    for row in rows:
        score = f'{row["cvssScore"]:.1f} {_severity_chip(row["severity"])}' if row["cvssScore"] is not None else "-"
        epss = f'{row["epss"] * 100:.1f}%' if row["epss"] is not None else "-"
        body.append(
            f'<tr><td>{_e(row["cveId"])}</td>'
            f'<td title="{_e(row["name"])}">{_e(row["vendor"])} / {_e(row["product"])}</td>'
            f"<td>{score}</td><td>{epss}</td>"
            f'<td>{"예" if row["ransomwareUse"] else "-"}</td><td>{_e(row["addedOn"])}</td></tr>'
        )
    return (
        "<table><tr><th>CVE</th><th>벤더 / 제품</th><th>CVSS</th><th>EPSS</th><th>랜섬웨어</th><th>KEV 추가일</th></tr>"
        + "".join(body)
        + "</table>"
    )


def _headlines(rows):
    """맨 위에 보여줄 보안사고 헤드라인. 제목을 누르면 기사 링크로 이동한다."""
    if not rows:
        return '<div class="empty">해당 기간에 보안사고 기사가 없습니다.</div>'
    items = []
    for number, row in enumerate(rows, start=1):
        items.append(
            f'<li><span class="rank">{number}</span>'
            f'<a class="headline" href="{_e(_safe_url(row["url"]))}" target="_blank" rel="noopener noreferrer" '
            f'title="{_e(row["title"])}">{_e(row["title"])}</a>'
            f'<span class="meta">{_e(row["source"])} · {_e(row["publishedAt"][:10])}</span></li>'
        )
    return f'<ol class="headlines">{"".join(items)}</ol>'


def _hot_list(rows):
    """지금 주목받는 취약점. 최근 뉴스 언급이 많은 순. 제목은 NVD 상세 페이지, 언급 기사는 기사 링크로 이동한다."""
    if not rows:
        return (
            f'<div class="empty">조건에 맞는 취약점이 없습니다 '
            f"(CVSS {HOT_MIN_CVSS:.1f} 이상, EPSS {HOT_MIN_EPSS * 100:.0f}% 이상).</div>"
        )
    items = []
    for number, row in enumerate(rows, start=1):
        meta = [row["cveId"], f'{row["vendor"]} / {row["product"]}', f'CVSS {row["cvssScore"]:.1f}',
                f'EPSS {row["epss"] * 100:.1f}%', f'KEV 추가 {row["addedOn"]}']
        if row["ransomwareUse"]:
            meta.append("랜섬웨어 연관")
        link = f"{NVD_DETAIL_URL}{quote(row['cveId'])}"
        if row["mentions"]:
            articles = " · ".join(
                f'<a href="{_e(_safe_url(a["url"]))}" target="_blank" rel="noopener noreferrer">{_e(a["title"])}</a>'
                for a in row["articles"]
            )
            mention = f'<div class="mentions"><b>뉴스 {row["mentions"]}건 언급</b> {articles}</div>'
        else:
            mention = f'<div class="mentions none">최근 {HOT_WINDOW_DAYS}일 뉴스 언급 없음</div>'
        items.append(
            f'<li><span class="rank">{number}</span><div class="hot-body">'
            f'<div class="kev-head">{_severity_chip(row["severity"])}'
            f'<a class="headline" href="{_e(link)}" target="_blank" rel="noopener noreferrer">{_e(row["name"])}</a></div>'
            f'<div class="meta">{" · ".join(_e(part) for part in meta)}</div>{mention}</div></li>'
        )
    return f'<ol class="headlines hot">{"".join(items)}</ol>'


def _kev_preview(item):
    """KEV 1건을 헤드라인 형식으로 미리 보여준다. 제목을 누르면 NVD 상세 페이지로 이동한다."""
    if item is None:
        return '<div class="empty">해당 기간에 데이터가 없습니다.</div>'
    description = item["description"]
    if len(description) > PREVIEW_CHARS:
        description = description[:PREVIEW_CHARS].rstrip() + "…"
    meta = [item["cveId"], f'{item["vendor"]} / {item["product"]}', f'KEV 추가 {item["addedOn"]}']
    if item["cvssScore"] is not None:
        meta.append(f'CVSS {item["cvssScore"]:.1f}')
    if item["epss"] is not None:
        meta.append(f'EPSS {item["epss"] * 100:.1f}%')
    if item["ransomwareUse"]:
        meta.append("랜섬웨어 연관")
    link = f"{NVD_DETAIL_URL}{quote(item['cveId'])}"
    return (
        f'<div class="kev-head">{_severity_chip(item["severity"])}'
        f'<a class="headline" href="{_e(link)}" target="_blank" rel="noopener noreferrer">{_e(item["name"])}</a></div>'
        f'<div class="meta">{" · ".join(_e(part) for part in meta)}</div>'
        f'<p class="preview">{_e(description)}</p>'
    )


def _incident_table(rows):
    if not rows:
        return '<div class="empty">나머지 기사가 없습니다.</div>'
    body = []
    for row in rows:
        cves = ", ".join(_e(cve) for cve in row["cves"][:3])
        body.append(
            f'<tr><td>{_e(row["publishedAt"][:10])}</td><td>{_e(row["source"])}</td>'
            f'<td><a href="{_e(_safe_url(row["url"]))}" target="_blank" rel="noopener noreferrer">{_e(row["title"])}</a></td>'
            f"<td>{cves or '-'}</td></tr>"
        )
    return (
        "<table><tr><th>날짜</th><th>출처</th><th>제목</th><th>관련 CVE</th></tr>" + "".join(body) + "</table>"
    )


def _controls(start, end, today, first):
    presets = [("오늘", today, today), ("7일", today - timedelta(days=6), today),
               ("30일", today - timedelta(days=29), today), ("90일", today - timedelta(days=89), today)]
    if first:
        presets.append(("전체", first, today))
    links = "".join(f'<a href="/dashboard?from={a.isoformat()}&to={b.isoformat()}">{label}</a>' for label, a, b in presets)
    return (
        '<form class="controls" method="get" action="/dashboard">'
        f'<label>시작 <input type="date" name="from" value="{start.isoformat()}"></label>'
        f'<label>끝 <input type="date" name="to" value="{end.isoformat()}"></label>'
        f'<button type="submit">조회</button>{links}</form>'
    )


def render(data, today, first=None, report=False):
    """build()의 결과를 HTML 문자열로 만든다. report=True면 조회 입력을 숨긴다(이미지 캡처용)."""
    start = date.fromisoformat(data["range"]["from"])
    end = date.fromisoformat(data["range"]["to"])
    totals = data["totals"]
    cards = [
        ("KEV 추가", totals["kevAdded"]),
        ("랜섬웨어 연관", totals["ransomware"]),
        ("CRITICAL", totals["critical"]),
        ("보안사고 기사", totals["incidents"]),
    ]
    cards_html = "".join(
        f'<div class="card c{number}"><div class="label">{_e(label)}</div><div class="value">{value}</div></div>'
        for number, (label, value) in enumerate(cards, start=1)
    )
    controls = "" if report else _controls(start, end, today, first)
    return f"""<!doctype html>
<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=1200">
<title>취약점 · 보안사고 대시보드</title><style>{CSS}</style></head>
<body><div class="page">
<h1>취약점 · 보안사고 대시보드</h1>
<div class="sub">{_e(start.isoformat())} ~ {_e(end.isoformat())} ({data["range"]["days"]}일) · 기준일 {_e(today.isoformat())}</div>
<hr class="rule">
{controls}
<div class="panel slim"><div class="kicker">Headlines</div><h2>주요 보안사고 헤드라인 (최신 {HEADLINE_COUNT}건)</h2>{_headlines(data["headlines"])}</div>
<div class="cards">{cards_html}</div>
<div class="panel"><div class="kicker">Hot Now</div><h2>지금 주목받는 취약점 (CVSS {HOT_MIN_CVSS:.1f}+ · EPSS {HOT_MIN_EPSS * 100:.0f}%+ · 뉴스 언급순)</h2>{_hot_list(data["hot"])}</div>
<div class="panel"><div class="kicker">KEV Preview</div><h2>KEV 미리보기 (CRITICAL 우선, 최신 1건)</h2>{_kev_preview(data["kevHighlight"])}</div>
<div class="panel"><div class="kicker">Exploit Risk</div><h2>악용 가능성(EPSS) 상위 {TOP_LIMIT}</h2>{_top_risk_table(data["topRisk"])}</div>
<div class="grid">
<div class="panel"><div class="kicker">Severity</div><h2>심각도 분포 (CVSS)</h2>{_bars([{"label": r["severity"], "count": r["count"]} for r in data["severity"]], "label", lambda r: SEVERITY_COLORS[r["label"]])}</div>
<div class="panel"><div class="kicker">Vendors</div><h2>벤더별 KEV 추가 상위 {VENDOR_LIMIT}</h2>{_bars([{"label": r["vendor"], "count": r["count"]} for r in data["vendors"]], "label") or '<div class="empty">해당 기간에 데이터가 없습니다.</div>'}</div>
</div>
<div class="panel"><div class="kicker">More News</div><h2>보안사고 기사 (헤드라인 외 최근 {TOP_LIMIT}건)</h2>{_incident_table(data["incidents"])}</div>
<div class="foot">출처: CISA KEV, NVD(CVSS), FIRST EPSS, 보안 뉴스 RSS(기사 제목과 링크만 표시)</div>
</div></body></html>"""
