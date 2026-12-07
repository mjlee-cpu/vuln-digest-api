from datetime import UTC, datetime, timedelta

from app import db, nvd, pipeline
from tests.samples import EPSS_PAGE, RSS_XML, ZYXEL, nvd_cve

DT = "2026-12-04"
NOW = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)


def fakes():
    return {
        "kev": lambda: {"vulnerabilities": [ZYXEL]},
        "cvss": lambda: {"pages": [{"vulnerabilities": [nvd_cve()]}]},
        "epss": lambda: {"pages": [EPSS_PAGE]},
        "incidents": lambda: {"feeds": [{"source": "example", "xml": RSS_XML}]},
    }


def test_run_all_loads_every_source(conn):
    results = pipeline.run_all(conn, fetchers=fakes(), dt=DT, now=NOW)

    assert results["kev"] == {"fetched": 1, "saved": 1, "skipped": 0}
    assert results["cvss"] == {"cleaned": 1, "skipped": 0, "saved": 1}
    assert results["epss"] == {"cleaned": 1, "skipped": 1, "saved": 1}
    assert results["incidents"] == {"cleaned": 1, "skipped": 2, "saved": 1}
    for table in db.COUNTABLE_TABLES:
        assert db.count_rows(conn, table) == 1


def test_run_all_twice_keeps_row_counts(conn):
    pipeline.run_all(conn, fetchers=fakes(), dt=DT, now=NOW)
    pipeline.run_all(conn, fetchers=fakes(), dt=DT, now=NOW)
    for table in db.COUNTABLE_TABLES:
        assert db.count_rows(conn, table) == 1


def test_one_failing_source_does_not_stop_the_others(conn):
    def broken():
        raise TimeoutError("응답없음")

    results = pipeline.run_all(conn, fetchers=dict(fakes(), epss=broken), dt=DT, now=NOW)

    assert results["epss"]["error"].startswith("TimeoutError")
    assert "error" not in results["incidents"]
    assert db.count_rows(conn, "incidents") == 1
    assert db.count_rows(conn, "epss_scores") == 0


def test_only_runs_selected_sources(conn):
    results = pipeline.run_all(conn, only=["kev"], fetchers=fakes(), dt=DT, now=NOW)
    assert list(results) == ["kev"]


def test_epss_asks_only_for_cves_already_in_kev(conn):
    asked = []
    pipeline.run_all(conn, only=["kev"], fetchers=fakes(), dt=DT, now=NOW)
    original = pipeline.epss.fetch
    pipeline.epss.fetch = lambda ids: asked.append(list(ids)) or {"pages": []}
    try:
        pipeline.run_all(conn, only=["epss"], dt=DT, now=NOW)
    finally:
        pipeline.epss.fetch = original
    assert asked == [["CVE-2020-29583"]]


def test_nvd_gets_everything_first_then_only_recent(conn, monkeypatch):
    calls = []

    def recorder(since=None, until=None):
        calls.append(since)
        return {"pages": [{"vulnerabilities": [nvd_cve()]}]}

    monkeypatch.setattr(nvd, "fetch", recorder)

    pipeline.run_all(conn, only=["cvss"], dt=DT, now=NOW)  # 테이블이 비어 있으면 전체
    pipeline.run_all(conn, only=["cvss"], dt=DT, now=NOW)  # 이후에는 최근 7일
    pipeline.run_all(conn, only=["cvss"], nvd_full=True, dt=DT, now=NOW)  # 강제 전체

    assert calls == [None, NOW - timedelta(days=pipeline.NVD_RECENT_DAYS), None]


def test_reload_all_restores_every_table_from_files(conn):
    pipeline.run_all(conn, fetchers=fakes(), dt=DT, now=NOW)
    conn.execute("TRUNCATE vulnerabilities, cvss_scores, epss_scores, incidents")
    conn.commit()

    results = pipeline.reload_all(conn, DT)

    assert all(result == {"saved": 1} for result in results.values())
    for table in db.COUNTABLE_TABLES:
        assert db.count_rows(conn, table) == 1


def test_reload_all_reports_missing_files(conn):
    results = pipeline.reload_all(conn, "2000-01-01")
    assert all("error" in result for result in results.values())
