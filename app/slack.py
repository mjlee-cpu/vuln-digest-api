"""Slack에 대시보드 이미지를 올린다.

Bot 토큰(xoxb-)으로 새 업로드 방식 3단계를 쓴다 (files.upload는 폐지됨).
  1. files.getUploadURLExternal: 업로드 주소와 file_id 받기
  2. 받은 주소로 파일 바이트 전송
  3. files.completeUploadExternal: 채널에 공유 확정

환경변수: SLACK_BOT_TOKEN (필수), SLACK_CHANNEL_ID (필수, 예: C0123456789).
토큰은 로그와 오류 메시지에 절대 출력하지 않는다.
필요한 권한: files:write (그리고 앱이 채널에 초대되어 있어야 함).
"""

import argparse
import json
import os
import sys
import urllib.parse
import urllib.request
from datetime import date

from app import dashboard, db, report

API = "https://slack.com/api/"
TIMEOUT = 60


class SlackError(RuntimeError):
    pass


def send(req):
    """요청을 보내고 응답 바이트를 돌려준다. 시험에서는 이 함수를 바꿔 끼운다."""
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return resp.read()


def _call(token, method, *, form=None, body=None, send=send):
    headers = {"Authorization": f"Bearer {token}"}
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    else:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json; charset=utf-8"
    reply = json.loads(send(urllib.request.Request(API + method, data=data, headers=headers, method="POST")))
    if not reply.get("ok"):
        raise SlackError(f"{method} 실패: {reply.get('error', 'unknown')}")
    return reply


def upload_png(token, channel, png, filename, title, comment=None, send=send):
    """PNG 바이트를 채널에 올리고 file_id를 돌려준다."""
    if not token or not channel:
        raise SlackError("SLACK_BOT_TOKEN과 SLACK_CHANNEL_ID가 필요합니다.")
    first = _call(token, "files.getUploadURLExternal", form={"filename": filename, "length": len(png)}, send=send)
    upload_url = first["upload_url"]
    if not upload_url.startswith("https://"):
        raise SlackError("업로드 주소가 https가 아닙니다.")
    send(urllib.request.Request(upload_url, data=png, headers={"Content-Type": "image/png"}, method="POST"))
    body = {"files": [{"id": first["file_id"], "title": title}], "channel_id": channel}
    if comment:
        body["initial_comment"] = comment
    _call(token, "files.completeUploadExternal", body=body, send=send)
    return first["file_id"]


def comment_for(data):
    """이미지 위에 붙는 한 줄 요약."""
    t = data["totals"]
    r = data["range"]
    return (
        f"취약점·보안사고 리포트 {r['from']} ~ {r['to']}\n"
        f"KEV 추가 {t['kevAdded']}건 · 랜섬웨어 연관 {t['ransomware']}건 · CRITICAL {t['critical']}건 · 보안사고 기사 {t['incidents']}건"
    )


def main(argv=None, send=send):
    parser = argparse.ArgumentParser(description="대시보드 PNG를 만들어 Slack에 올리기")
    parser.add_argument("--days", type=int, default=report.DEFAULT_DAYS)
    parser.add_argument("--dry-run", action="store_true", help="PNG만 만들고 Slack에는 보내지 않음")
    args = parser.parse_args(argv)
    if not 1 <= args.days <= dashboard.MAX_RANGE_DAYS:
        print(f"--days는 1~{dashboard.MAX_RANGE_DAYS}", file=sys.stderr)
        return 2
    token = os.environ.get("SLACK_BOT_TOKEN")
    channel = os.environ.get("SLACK_CHANNEL_ID")
    if not args.dry_run and not (token and channel):
        print("SLACK_BOT_TOKEN과 SLACK_CHANNEL_ID 환경변수가 필요합니다.", file=sys.stderr)
        return 2
    conn = db.connect()
    try:
        db.init_schema(conn)
        made = report.make(conn, days=args.days)
        data = dashboard.build(conn, date.fromisoformat(made["from"]), date.fromisoformat(made["to"]))
    finally:
        conn.close()
    print(made)
    if args.dry_run:
        return 0
    with open(made["path"], "rb") as f:
        png = f.read()
    try:
        file_id = upload_png(token, channel, png, f"dashboard-{made['to']}.png", f"취약점 대시보드 {made['to']}", comment_for(data), send=send)
    except SlackError as e:
        print(f"Slack 전송 실패: {e}", file=sys.stderr)
        return 1
    print({"slack_file_id": file_id})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
