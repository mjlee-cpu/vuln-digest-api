"""Slack 채널에 일일 요약 메시지(Block Kit)를 보낸다.

이미지가 아니라 글자 메시지로 보낸다. 글자가 크게 보이고 CVE, 기사, 대시보드 링크를 누를 수 있다.
chat.postMessage 한 번으로 보내며, 필요한 권한은 chat:write (그리고 앱이 채널에 초대되어 있어야 함).

환경변수: SLACK_BOT_TOKEN (필수), SLACK_CHANNEL_ID (필수, 예: C0123456789),
          DASHBOARD_URL (선택, 예: http://192.168.22.35:30800). 있으면 대시보드 링크를 붙인다.
토큰은 로그와 오류 메시지에 절대 출력하지 않는다.
"""

import argparse
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from datetime import UTC, date, datetime, timedelta

from app import dashboard, db

API = "https://slack.com/api/"
TIMEOUT = 30
DEFAULT_DAYS = 7
HOT_SHOWN = 5
FALLBACK_SHOWN = 3  # Hot이 비는 날 대신 보여줄 KEV 위험도 상위 수
NEWS_SHOWN = 5
TITLE_CHARS = 90
SECTION_LIMIT = 2900  # Slack section 글자 제한은 3000
SEVERITY_ICON = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}


class SlackError(RuntimeError):
    pass


def send(req):
    """요청을 보내고 응답 바이트를 돌려준다. 시험에서는 이 함수를 바꿔 끼운다."""
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return resp.read()


def _call(token, method, body, send=send):
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json; charset=utf-8",
    }
    req = urllib.request.Request(API + method, data=json.dumps(body).encode(), headers=headers, method="POST")
    reply = json.loads(send(req))
    if not reply.get("ok"):
        raise SlackError(f"{method} 실패: {reply.get('error', 'unknown')}")
    return reply


# ----- 메시지 만들기 -----


def _esc(text):
    """Slack mrkdwn에서 특별한 의미인 & < > 를 막는다."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _short(text, limit=TITLE_CHARS):
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _link(url, text):
    """<주소|글자> 링크. http, https가 아니면 링크 없이 글자만 돌려준다."""
    text = _esc(_short(text))
    if urllib.parse.urlparse(str(url)).scheme.lower() not in ("http", "https"):
        return text
    safe = str(url).replace(" ", "%20").replace("|", "%7C").replace(">", "%3E").replace("<", "%3C")
    return f"<{safe}|{text}>"


def _section(text):
    return {"type": "section", "text": {"type": "mrkdwn", "text": text[:SECTION_LIMIT]}}


def _cve_lines(row, articles=None):
    icon = SEVERITY_ICON.get(row.get("severity"), "⚪")
    link = _link(f"{dashboard.NVD_DETAIL_URL}{urllib.parse.quote(row['cveId'])}", row["name"])
    meta = [row["cveId"], f"{row['vendor']} / {row['product']}"]
    if row.get("cvssScore") is not None:
        meta.append(f"CVSS {row['cvssScore']:.1f}")
    if row.get("epss") is not None:
        meta.append(f"EPSS {row['epss'] * 100:.1f}%")
    meta.append(f"KEV 추가 {row['addedOn']}")
    if row.get("ransomwareUse"):
        meta.append("랜섬웨어 연관")
    lines = [f"{icon} *{link}*", "  " + _esc(" · ".join(meta))]
    if articles is not None:
        if row.get("mentions"):
            shown = " · ".join(_link(a["url"], a["title"]) for a in articles)
            lines.append(f"  📰 최근 뉴스 {row['mentions']}건 언급: {shown}")
        else:
            lines.append(f"  📰 최근 {dashboard.HOT_WINDOW_DAYS}일 뉴스 언급 없음")
    return "\n".join(lines)


def build_message(data, dashboard_url=None):
    """dashboard.build 결과를 Slack 메시지(text, blocks)로 바꾼다."""
    r, t = data["range"], data["totals"]
    blocks = [
        {"type": "header", "text": {"type": "plain_text", "text": f"취약점·보안사고 일일 리포트 {r['to']}"}},
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": f"기간 {r['from']} ~ {r['to']} ({r['days']}일) · 출처: CISA KEV, NVD, FIRST EPSS, 보안 뉴스",
                }
            ],
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*KEV 신규*\n{t['kevAdded']}건"},
                {"type": "mrkdwn", "text": f"*랜섬웨어 연관*\n{t['ransomware']}건"},
                {"type": "mrkdwn", "text": f"*CRITICAL*\n{t['critical']}건"},
                {"type": "mrkdwn", "text": f"*보안사고 기사*\n{t['incidents']}건"},
            ],
        },
        {"type": "divider"},
    ]

    hot = data["hot"][:HOT_SHOWN]
    if hot:
        body = "\n\n".join(_cve_lines(row, row["articles"]) for row in hot)
        blocks.append(_section(f"*🔥 지금 주목받는 취약점*\n{body}"))
    else:
        note = f"CVSS {dashboard.HOT_MIN_CVSS:.1f} 이상, EPSS {dashboard.HOT_MIN_EPSS * 100:.0f}% 이상인 항목이 이 기간에 없습니다."
        blocks.append(_section(f"*🔥 지금 주목받는 취약점*\n_{note}_"))
        top = data["topRisk"][:FALLBACK_SHOWN]
        if top:
            body = "\n\n".join(_cve_lines(row) for row in top)
            blocks.append(_section(f"*📌 이 기간 KEV 위험도 상위 {len(top)}건* (EPSS 순)\n{body}"))

    news = (data["headlines"] + data["incidents"])[:NEWS_SHOWN]
    blocks.append({"type": "divider"})
    if news:
        lines = [f"• {_link(n['url'], n['title'])} — {_esc(n['source'])} · {_esc(n['publishedAt'][:10])}" for n in news]
        blocks.append(_section("*📰 보안 뉴스*\n" + "\n".join(lines)))
    else:
        blocks.append(_section("*📰 보안 뉴스*\n_이 기간에 보안사고 기사가 없습니다._"))

    if dashboard_url:
        query = urllib.parse.urlencode({"from": r["from"], "to": r["to"]})
        url = f"{dashboard_url.rstrip('/')}/dashboard?{query}"
        blocks.append(_section(f"{_link(url, '대시보드에서 날짜별로 자세히 보기 →')}  _(사내 VPN 연결 필요)_"))

    text = (
        f"취약점·보안사고 일일 리포트 {r['to']} — KEV 신규 {t['kevAdded']}건, "
        f"랜섬웨어 연관 {t['ransomware']}건, CRITICAL {t['critical']}건, 보안사고 기사 {t['incidents']}건"
    )
    return {"text": text, "blocks": blocks}


def preview_text(message):
    """보내기 전에 눈으로 볼 수 있게 메시지를 글자로 풀어 쓴다. 링크는 `글자 (주소)` 형태."""
    out = []
    for block in message["blocks"]:
        if block["type"] == "header":
            out.append(f"# {block['text']['text']}")
        elif block["type"] == "divider":
            out.append("-" * 40)
        elif block["type"] == "context":
            out.extend(e["text"] for e in block["elements"])
        elif block["type"] == "section" and "fields" in block:
            out.append("   |   ".join(f["text"].replace("\n", ": ") for f in block["fields"]))
        elif block["type"] == "section":
            out.append(block["text"]["text"])
    text = "\n".join(out)
    text = re.sub(r"<(https?://[^|>]+)\|([^>]+)>", r"\2 (\1)", text)
    return text.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")


def post_message(token, channel, message, send=send):
    """메시지를 채널에 보내고 Slack이 돌려준 ts(메시지 시각 ID)를 돌려준다."""
    if not token or not channel:
        raise SlackError("SLACK_BOT_TOKEN과 SLACK_CHANNEL_ID가 필요합니다.")
    body = {"channel": channel, "unfurl_links": False, "unfurl_media": False, **message}
    return _call(token, "chat.postMessage", body, send=send)["ts"]


def main(argv=None, send=send):
    parser = argparse.ArgumentParser(description="일일 요약을 Slack 메시지로 보내기")
    parser.add_argument("--days", type=int, default=DEFAULT_DAYS)
    parser.add_argument("--dry-run", action="store_true", help="메시지를 만들어 화면에만 보여주고 Slack에는 보내지 않음")
    args = parser.parse_args(argv)
    if not 1 <= args.days <= dashboard.MAX_RANGE_DAYS:
        print(f"--days는 1~{dashboard.MAX_RANGE_DAYS}", file=sys.stderr)
        return 2
    token = os.environ.get("SLACK_BOT_TOKEN")
    channel = os.environ.get("SLACK_CHANNEL_ID")
    if not args.dry_run and not (token and channel):
        print("SLACK_BOT_TOKEN과 SLACK_CHANNEL_ID 환경변수가 필요합니다.", file=sys.stderr)
        return 2
    end: date = datetime.now(UTC).date()
    start = end - timedelta(days=args.days - 1)
    conn = db.connect()
    try:
        db.init_schema(conn)
        data = dashboard.build(conn, start, end)
    finally:
        conn.close()
    message = build_message(data, os.environ.get("DASHBOARD_URL"))
    if args.dry_run:
        print(preview_text(message))
        return 0
    try:
        ts = post_message(token, channel, message, send=send)
    except SlackError as e:
        print(f"Slack 전송 실패: {e}", file=sys.stderr)
        return 1
    print({"slack_ts": ts})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
