from app import db, epss, incidents, ingest, storage
from tests.samples import EPSS_PAGE, RSS_XML

DT = "2026-12-04"


def fake_epss_fetch():
    return {"pages": [EPSS_PAGE]}


def run_epss(conn, dt=DT):
    return ingest.run(conn, epss.SOURCE, fake_epss_fetch, epss.clean, db.upsert_epss, dt)


def test_run_saves_files_and_rows(conn):
    assert run_epss(conn) == {"cleaned": 1, "skipped": 1, "saved": 1}
    assert storage.read_json(ingest.raw_path("epss", DT)) == fake_epss_fetch()
    assert len(storage.read_jsonl(ingest.clean_path("epss", DT))) == 1
    assert db.count_rows(conn, "epss_scores") == 1


def test_run_twice_keeps_one_row(conn):
    run_epss(conn)
    run_epss(conn)
    assert db.count_rows(conn, "epss_scores") == 1


def test_reload_restores_rows_from_clean_file(conn):
    run_epss(conn)
    conn.execute("TRUNCATE epss_scores")
    conn.commit()

    assert ingest.reload(conn, "epss", db.upsert_epss, DT) == 1
    assert db.count_rows(conn, "epss_scores") == 1


def test_epss_upsert_updates_score(conn):
    run_epss(conn)
    newer = {"pages": [{"data": [{"cve": "CVE-2020-29583", "epss": "0.5", "percentile": "0.6", "date": "2026-12-05"}]}]}
    ingest.run(conn, "epss", lambda: newer, epss.clean, db.upsert_epss, "2026-12-05")

    row = conn.execute("SELECT epss, scored_on FROM epss_scores").fetchone()
    assert row["epss"] == 0.5
    assert row["scored_on"].isoformat() == "2026-12-05"


def test_incident_upsert_keeps_first_seen_at(conn):
    def fetch():
        return {"feeds": [{"source": "example", "xml": RSS_XML}]}

    ingest.run(conn, "incidents", fetch, incidents.clean, db.upsert_incidents, DT)
    first = conn.execute("SELECT first_seen_at FROM incidents").fetchone()["first_seen_at"]
    ingest.run(conn, "incidents", fetch, incidents.clean, db.upsert_incidents, DT)
    second = conn.execute("SELECT first_seen_at FROM incidents").fetchone()["first_seen_at"]

    assert db.count_rows(conn, "incidents") == 1
    assert first == second


def test_count_rows_rejects_unknown_table(conn):
    import pytest

    with pytest.raises(ValueError):
        db.count_rows(conn, "pg_user; DROP TABLE x")
