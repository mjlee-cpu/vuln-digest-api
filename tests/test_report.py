from datetime import date

import pytest

from app import report, storage

TODAY = date(2026, 12, 4)
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def test_make_saves_png_under_report_partition(conn):
    seen = {}

    def fake_shot(html):
        seen["html"] = html
        return PNG_MAGIC + b"fake"

    result = report.make(conn, today=TODAY, days=7, shot=fake_shot)
    assert result["from"] == "2026-11-28"
    assert result["to"] == "2026-12-04"
    assert result["bytes"] == len(PNG_MAGIC) + 4
    assert storage.data_root().joinpath("report/dashboard/dt=2026-12-04/dashboard.png").read_bytes().startswith(PNG_MAGIC)
    assert "2026-11-28 ~ 2026-12-04" in seen["html"]


def test_report_html_hides_date_form(conn):
    html = report.build_html(conn, date(2026, 12, 1), TODAY, TODAY)
    assert "<form" not in html


def test_make_overwrites_same_day_file(conn):
    report.make(conn, today=TODAY, shot=lambda html: PNG_MAGIC + b"1")
    report.make(conn, today=TODAY, shot=lambda html: PNG_MAGIC + b"22")
    path = storage.data_root() / report.png_path("2026-12-04")
    assert path.read_bytes() == PNG_MAGIC + b"22"


def test_main_rejects_bad_days(capsys):
    assert report.main(["--days", "0"]) == 2
    assert report.main(["--days", "99999"]) == 2


def test_real_browser_renders_png():
    sync_api = pytest.importorskip("playwright.sync_api")
    try:
        with sync_api.sync_playwright() as p:
            p.chromium.launch().close()
    except Exception:  # noqa: BLE001 - 브라우저가 설치되지 않은 환경에서는 건너뛴다
        pytest.skip("Chromium 미설치")
    png = report.html_to_png("<html><body><h1>hello</h1></body></html>")
    assert png.startswith(PNG_MAGIC)
