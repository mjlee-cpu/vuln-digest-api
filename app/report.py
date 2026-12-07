"""대시보드를 PNG 이미지로 만든다 (Slack에 보낼 리포트).

서버를 띄우지 않고, 화면 HTML을 바로 브라우저(Playwright Chromium)에 넣어 캡처한다.
화면은 외부 요청이 없고 가로 1200px로 고정이라 이 방식이 가능하다.
"""

import argparse
import sys
from datetime import UTC, datetime, timedelta

from app import dashboard, db, storage

SOURCE = "dashboard"
PAGE_WIDTH = 1200  # dashboard.py의 .page 폭과 같아야 한다
DEFAULT_DAYS = 7
SCALE = 2  # 글자가 또렷하도록 2배 해상도


def png_path(dt):
    return storage.partition_path("report", SOURCE, dt, "dashboard.png")


def build_html(conn, start, end, today):
    return dashboard.render(dashboard.build(conn, start, end), today, first=dashboard.first_date(conn), report=True)


def html_to_png(html):
    """HTML 문자열을 전체 페이지 PNG 바이트로 만든다."""
    # 브라우저가 없는 환경(시험 등)에서도 이 모듈을 불러올 수 있게 늦게 가져온다
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": PAGE_WIDTH, "height": 800}, device_scale_factor=SCALE)
            page.set_content(html, wait_until="load")
            return page.screenshot(full_page=True, type="png")
        finally:
            browser.close()


def make(conn, today=None, days=DEFAULT_DAYS, shot=html_to_png):
    """오늘까지 최근 days일 대시보드를 PNG로 저장하고 {"path","bytes","from","to"}를 돌려준다."""
    today = today or datetime.now(UTC).date()
    start = today - timedelta(days=days - 1)
    png = shot(build_html(conn, start, today, today))
    rel = png_path(today.isoformat())
    storage.write_bytes(rel, png)
    return {"path": str(storage.data_root() / rel), "bytes": len(png), "from": start.isoformat(), "to": today.isoformat()}


def main(argv=None):
    parser = argparse.ArgumentParser(description="대시보드 PNG 만들기")
    parser.add_argument("--days", type=int, default=DEFAULT_DAYS, help="오늘까지 최근 며칠 (기본 7)")
    args = parser.parse_args(argv)
    if not 1 <= args.days <= dashboard.MAX_RANGE_DAYS:
        print(f"--days는 1~{dashboard.MAX_RANGE_DAYS}", file=sys.stderr)
        return 2
    conn = db.connect()
    try:
        db.init_schema(conn)
        print(make(conn, days=args.days))
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
