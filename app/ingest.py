"""출처 하나를 raw 파일 -> clean 파일 -> DB 순서로 처리하는 공통 흐름.

KEV 외의 출처(cvss, epss, incidents)가 같이 쓴다. KEV는 app/collector.py가 따로 처리한다.
"""

from datetime import UTC, datetime

from app import storage


def today():
    return datetime.now(UTC).date().isoformat()


def raw_path(source, dt):
    return storage.partition_path("raw", source, dt, "raw.json")


def clean_path(source, dt):
    return storage.partition_path("clean", source, dt, "items.jsonl")


def run(conn, source, fetch, clean, upsert, dt=None):
    """내려받아 raw 저장, 정제해서 clean 저장, DB 적재. 건수 요약을 돌려준다."""
    dt = dt or today()
    storage.write_json(raw_path(source, dt), fetch())
    items, skipped = clean(storage.read_json(raw_path(source, dt)))
    storage.write_jsonl(clean_path(source, dt), items)
    return {"cleaned": len(items), "skipped": skipped, "saved": upsert(conn, items)}


def reload(conn, source, upsert, dt):
    """내려받지 않고 clean 파일에서 DB만 다시 채운다. 저장한 건수를 돌려준다."""
    return upsert(conn, storage.read_jsonl(clean_path(source, dt)))
