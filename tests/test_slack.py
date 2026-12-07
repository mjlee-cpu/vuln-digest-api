import json
import urllib.parse

import pytest

from app import report, slack

TOKEN = "xoxb-test-token"


class FakeSlack:
    """Slack 서버 흉내. 요청을 기록하고 미리 정한 응답을 돌려준다."""

    def __init__(self, fail_at=None):
        self.calls = []
        self.fail_at = fail_at

    def __call__(self, req):
        self.calls.append(req)
        url = req.full_url
        if url.endswith("files.getUploadURLExternal"):
            if self.fail_at == "get":
                return json.dumps({"ok": False, "error": "invalid_auth"}).encode()
            return json.dumps({"ok": True, "upload_url": "https://files.slack.com/upload/v1/abc", "file_id": "F123"}).encode()
        if url.startswith("https://files.slack.com/"):
            return b"OK - 4"
        if url.endswith("files.completeUploadExternal"):
            if self.fail_at == "complete":
                return json.dumps({"ok": False, "error": "channel_not_found"}).encode()
            return json.dumps({"ok": True, "files": [{"id": "F123"}]}).encode()
        raise AssertionError(url)


def test_upload_runs_three_steps_in_order():
    fake = FakeSlack()
    file_id = slack.upload_png(TOKEN, "C1", b"\x89PNGdata", "a.png", "제목", "코멘트", send=fake)
    assert file_id == "F123"
    urls = [c.full_url for c in fake.calls]
    assert urls == [
        "https://slack.com/api/files.getUploadURLExternal",
        "https://files.slack.com/upload/v1/abc",
        "https://slack.com/api/files.completeUploadExternal",
    ]
    form = urllib.parse.parse_qs(fake.calls[0].data.decode())
    assert form == {"filename": ["a.png"], "length": ["8"]}
    assert fake.calls[1].data == b"\x89PNGdata"
    body = json.loads(fake.calls[2].data)
    assert body == {"files": [{"id": "F123", "title": "제목"}], "channel_id": "C1", "initial_comment": "코멘트"}


def test_token_only_sent_to_slack_api_not_to_upload_url():
    fake = FakeSlack()
    slack.upload_png(TOKEN, "C1", b"x", "a.png", "t", send=fake)
    assert fake.calls[0].get_header("Authorization") == f"Bearer {TOKEN}"
    assert fake.calls[1].get_header("Authorization") is None
    assert fake.calls[2].get_header("Authorization") == f"Bearer {TOKEN}"


@pytest.mark.parametrize("stage,error", [("get", "invalid_auth"), ("complete", "channel_not_found")])
def test_slack_error_is_raised_without_leaking_token(stage, error):
    with pytest.raises(slack.SlackError) as exc:
        slack.upload_png(TOKEN, "C1", b"x", "a.png", "t", send=FakeSlack(fail_at=stage))
    assert error in str(exc.value)
    assert TOKEN not in str(exc.value)


def test_missing_token_or_channel_is_refused():
    with pytest.raises(slack.SlackError):
        slack.upload_png("", "C1", b"x", "a.png", "t", send=FakeSlack())
    with pytest.raises(slack.SlackError):
        slack.upload_png(TOKEN, "", b"x", "a.png", "t", send=FakeSlack())


def test_non_https_upload_url_is_refused():
    def send(req):
        return json.dumps({"ok": True, "upload_url": "http://evil.example/x", "file_id": "F1"}).encode()

    with pytest.raises(slack.SlackError):
        slack.upload_png(TOKEN, "C1", b"x", "a.png", "t", send=send)


def test_comment_summarizes_counts():
    data = {"range": {"from": "2026-11-28", "to": "2026-12-04"},
            "totals": {"kevAdded": 5, "ransomware": 1, "critical": 2, "incidents": 9}}
    text = slack.comment_for(data)
    assert "2026-11-28 ~ 2026-12-04" in text
    assert "KEV 추가 5건" in text and "보안사고 기사 9건" in text


def fake_make(conn, today=None, days=7, shot=None):
    path = report.storage.data_root() / "report/dashboard/dt=2026-12-04/dashboard.png"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"\x89PNGfake")
    return {"path": str(path), "bytes": 8, "from": "2026-11-28", "to": "2026-12-04"}


def test_main_dry_run_does_not_call_slack(conn, monkeypatch):
    monkeypatch.setattr(report, "make", fake_make)
    monkeypatch.delenv("SLACK_BOT_TOKEN", raising=False)
    fake = FakeSlack()
    assert slack.main(["--dry-run"], send=fake) == 0
    assert fake.calls == []


def test_main_requires_env_when_sending(conn, monkeypatch, capsys):
    monkeypatch.delenv("SLACK_BOT_TOKEN", raising=False)
    monkeypatch.delenv("SLACK_CHANNEL_ID", raising=False)
    assert slack.main([], send=FakeSlack()) == 2
    assert "SLACK_BOT_TOKEN" in capsys.readouterr().err


def test_main_uploads_and_returns_1_on_failure(conn, monkeypatch, capsys):
    monkeypatch.setattr(report, "make", fake_make)
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    monkeypatch.setenv("SLACK_CHANNEL_ID", "C1")
    ok = FakeSlack()
    assert slack.main([], send=ok) == 0
    assert len(ok.calls) == 3
    bad = FakeSlack(fail_at="complete")
    assert slack.main([], send=bad) == 1
    err = capsys.readouterr().err
    assert "channel_not_found" in err and TOKEN not in err
