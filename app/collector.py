import argparse
import json
import urllib.request
from datetime import UTC, datetime

from app import cleaner, db, storage

SOURCE = "kev"
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)


def fetch_catalog(url=KEV_URL, timeout=30):
    request = urllib.request.Request(url, headers={"User-Agent": "vuln-digest-api"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read())


def today():
    return datetime.now(UTC).date().isoformat()


def raw_path(dt):
    return storage.partition_path("raw", SOURCE, dt, "catalog.json")


def clean_path(dt):
    return storage.partition_path("clean", SOURCE, dt, "items.jsonl")


def save_raw(raw, dt):
    storage.write_json(raw_path(dt), raw)


def clean_to_file(dt):
    raw = storage.read_json(raw_path(dt))
    items, skipped = cleaner.clean_kev_catalog(raw)
    storage.write_jsonl(clean_path(dt), items)
    return {"cleaned": len(items), "skipped": skipped}


def load(conn, dt):
    items = storage.read_jsonl(clean_path(dt))
    db.init_schema(conn)
    return db.upsert_items(conn, items)


def collect(conn, fetch=fetch_catalog, dt=None):
    dt = dt or today()
    raw = fetch()
    save_raw(raw, dt)
    cleaned = clean_to_file(dt)
    saved = load(conn, dt)
    return {
        "fetched": len(raw["vulnerabilities"]),
        "saved": saved,
        "skipped": cleaned["skipped"],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--reload", metavar="DT", help="내려받지 않고 DT 날짜의 정제 파일만 DB에 다시 올린다")
    args = parser.parse_args()

    conn = db.connect()
    try:
        if args.reload:
            print({"saved": load(conn, args.reload)})
        else:
            print(collect(conn))
    finally:
        conn.close()


if __name__ == "__main__":
    main()
