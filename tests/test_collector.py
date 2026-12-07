import pytest

from app import collector, storage
from app.collector import collect
from tests.samples import ZYXEL

DT = "2026-12-04"


def fake_fetch():
    return {"vulnerabilities": [ZYXEL, {"cveID": "잘못된 값"}]}


def test_collect_saves_valid_items_and_counts_skipped(conn):
    result = collect(conn, fetch=fake_fetch)
    assert result == {"fetched": 2, "saved": 1, "skipped": 1}


def test_collect_twice_keeps_one_row(conn, db):
    collect(conn, fetch=fake_fetch)
    collect(conn, fetch=fake_fetch)
    assert len(db.recent(conn)) == 1


def test_fetch_failure_is_not_hidden(conn):
    def broken():
        raise TimeoutError("응답없음")

    with pytest.raises(TimeoutError):
        collect(conn, fetch=broken)


def test_clean_to_file_counts_skipped():
    collector.save_raw(fake_fetch(), DT)
    assert collector.clean_to_file(DT) == {"cleaned": 1, "skipped": 1}


def test_collect_writes_raw_and_clean_files(conn):
    collect(conn, fetch=fake_fetch, dt=DT)
    assert storage.read_json(collector.raw_path(DT)) == fake_fetch()
    items = storage.read_jsonl(collector.clean_path(DT))
    assert [item["cveId"] for item in items] == ["CVE-2020-29583"]


def test_same_day_twice_keeps_one_file_per_layer(conn):
    collect(conn, fetch=fake_fetch, dt=DT)
    collect(conn, fetch=fake_fetch, dt=DT)
    raw_dir = storage.data_root() / "raw" / "kev"
    assert [p.name for p in raw_dir.iterdir()] == [f"dt={DT}"]
    assert [p.name for p in (raw_dir / f"dt={DT}").iterdir()] == ["catalog.json"]


def test_load_restores_db_from_clean_file(conn, db):
    collect(conn, fetch=fake_fetch, dt=DT)
    conn.execute("TRUNCATE vulnerabilities")
    conn.commit()
    assert db.recent(conn) == []

    assert collector.load(conn, DT) == 1
    assert len(db.recent(conn)) == 1
