import json

import pytest

from app import slack

TOKEN = "xoxb-test-token"


class FakeSlack:
    """Slack 서버 흉내. 요청을 기록하고 미리 정한 응답을 돌려준다."""

    def __init__(self, error=None):
        self.calls = []
        self.error = error

    def __call__(self, req):
        self.calls.append(req)
        if self.error:
            return json.dumps({"ok": False, "error": self.error}).encode()
        return json.dumps({"ok": True, "ts": "1733600000.000100"}).encode()


def cve(**over):
    row = {
        "cveId": "CVE-2021-44228", "vendor": "Apache", "product": "Log4j2", "name": "Apache Log4j2 RCE",
        "addedOn": "2021-12-10", "ransomwareUse": True, "cvssScore": 10.0, "severity": "CRITICAL",
        "epss": 0.944, "mentions": 2,
        "articles": [{"title": "Log4Shell 재조명", "url": "https://news.example/a"},
                     {"title": "R&D <팀> 대응", "url": "https://news.example/b"}],
    }
    row.update(over)
    return row


def data(**over):
    base = {
        "range": {"from": "2026-12-02", "to": "2026-12-08", "days": 7},
        "totals": {"kevAdded": 4, "ransomware": 1, "critical": 2, "incidents": 70},
        "hot": [cve()],
        "topRisk": [cve(mentions=0, articles=[])],
        "headlines": [{"source": "TheHackerNews", "title": "새 제로데이", "url": "https://news.example/h", "publishedAt": "2026-12-08T01:00:00+00:00"}],
        "incidents": [],
    }
    base.update(over)
    return base


def texts(message):
    return "\n".join(
        b["text"]["text"] if "text" in b and isinstance(b["text"], dict) else "" for b in message["blocks"]
    )


def test_message_has_summary_counts_and_clickable_links():
    msg = slack.build_message(data(), "http://dash.local:30800/")
    body = texts(msg)
    assert "<https://nvd.nist.gov/vuln/detail/CVE-2021-44228|Apache Log4j2 RCE>" in body
    assert "<https://news.example/a|Log4Shell 재조명>" in body
    assert "<https://news.example/h|새 제로데이>" in body
    assert "http://dash.local:30800/dashboard?from=2026-12-02&to=2026-12-08" in body
    fields = [f["text"] for f in msg["blocks"][2]["fields"]]
    assert fields == ["*KEV 신규*\n4건", "*랜섬웨어 연관*\n1건", "*CRITICAL*\n2건", "*보안사고 기사*\n70건"]
    assert "KEV 신규 4건" in msg["text"]


def test_special_characters_in_titles_are_escaped():
    body = texts(slack.build_message(data()))
    assert "R&amp;D &lt;팀&gt; 대응" in body
    assert "R&D <팀>" not in body


def test_unsafe_urls_are_not_linked():
    bad = cve(articles=[{"title": "나쁜 링크", "url": "javascript:alert(1)"}])
    body = texts(slack.build_message(data(hot=[bad])))
    assert "javascript:" not in body
    assert "나쁜 링크" in body


def test_no_dashboard_link_without_url():
    assert "dashboard?" not in texts(slack.build_message(data()))


def test_empty_hot_falls_back_to_top_risk():
    body = texts(slack.build_message(data(hot=[])))
    assert "이 기간에 없습니다" in body
    assert "KEV 위험도 상위 1건" in body
    assert "뉴스 언급 없음" not in body  # 상위 목록에는 뉴스 줄을 붙이지 않는다


def test_hot_item_without_mentions_says_so():
    body = texts(slack.build_message(data(hot=[cve(mentions=0, articles=[])])))
    assert "뉴스 언급 없음" in body


def test_empty_data_still_builds():
    msg = slack.build_message(data(hot=[], topRisk=[], headlines=[], incidents=[]))
    body = texts(msg)
    assert "기사가 없습니다" in body


def test_long_section_is_cut_below_slack_limit():
    many = [cve(name="아주 긴 이름 " * 40, articles=[{"title": "t" * 500, "url": "https://x.example/" + "p" * 300}] * 3) for _ in range(5)]
    msg = slack.build_message(data(hot=many))
    for block in msg["blocks"]:
        if block["type"] == "section" and "text" in block:
            assert len(block["text"]["text"]) <= 3000
    assert len(msg["blocks"]) <= 50


def test_preview_text_is_readable():
    preview = slack.preview_text(slack.build_message(data(), "http://dash.local:30800"))
    assert "Apache Log4j2 RCE (https://nvd.nist.gov/vuln/detail/CVE-2021-44228)" in preview
    assert "R&D <팀> 대응" in preview
    assert "<https://" not in preview


def test_post_sends_to_chat_postmessage_with_channel():
    fake = FakeSlack()
    ts = slack.post_message(TOKEN, "C1", slack.build_message(data()), send=fake)
    assert ts == "1733600000.000100"
    (req,) = fake.calls
    assert req.full_url == "https://slack.com/api/chat.postMessage"
    assert req.get_header("Authorization") == f"Bearer {TOKEN}"
    body = json.loads(req.data)
    assert body["channel"] == "C1" and body["unfurl_links"] is False
    assert body["blocks"] and body["text"]


@pytest.mark.parametrize("error", ["invalid_auth", "not_in_channel", "channel_not_found"])
def test_slack_error_is_raised_without_leaking_token(error):
    with pytest.raises(slack.SlackError) as exc:
        slack.post_message(TOKEN, "C1", {"text": "x", "blocks": []}, send=FakeSlack(error=error))
    assert error in str(exc.value)
    assert TOKEN not in str(exc.value)


def test_missing_token_or_channel_is_refused():
    with pytest.raises(slack.SlackError):
        slack.post_message("", "C1", {}, send=FakeSlack())
    with pytest.raises(slack.SlackError):
        slack.post_message(TOKEN, "", {}, send=FakeSlack())


def test_main_dry_run_prints_and_does_not_call_slack(conn, monkeypatch, capsys):
    monkeypatch.delenv("SLACK_BOT_TOKEN", raising=False)
    fake = FakeSlack()
    assert slack.main(["--dry-run"], send=fake) == 0
    assert fake.calls == []
    assert "일일 리포트" in capsys.readouterr().out


def test_main_requires_env_when_sending(conn, monkeypatch, capsys):
    monkeypatch.delenv("SLACK_BOT_TOKEN", raising=False)
    monkeypatch.delenv("SLACK_CHANNEL_ID", raising=False)
    assert slack.main([], send=FakeSlack()) == 2
    assert "SLACK_BOT_TOKEN" in capsys.readouterr().err


def test_main_rejects_bad_days(conn):
    assert slack.main(["--days", "0"], send=FakeSlack()) == 2


def test_main_sends_and_returns_1_on_failure(conn, monkeypatch, capsys):
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    monkeypatch.setenv("SLACK_CHANNEL_ID", "C1")
    ok = FakeSlack()
    assert slack.main([], send=ok) == 0
    assert len(ok.calls) == 1
    bad = FakeSlack(error="not_in_channel")
    assert slack.main([], send=bad) == 1
    err = capsys.readouterr().err
    assert "not_in_channel" in err and TOKEN not in err
