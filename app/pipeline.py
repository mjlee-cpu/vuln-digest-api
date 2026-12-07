"""모든 출처를 한 번에 수집하는 실행 진입점.

python -m app.pipeline                    # kev, cvss, epss, incidents 전부
python -m app.pipeline --only kev,epss    # 일부만
python -m app.pipeline --nvd-full         # NVD를 전체 다시 받기
python -m app.pipeline --reload 2026-12-04  # 내려받지 않고 그 날짜의 clean 파일로 DB만 복구

출처 하나가 실패해도 나머지는 계속하고, 하나라도 실패하면 종료 코드 1로 끝난다.
"""

import argparse
import json
import sys
from datetime import UTC, datetime, timedelta

from app import collector, db, epss, incidents, ingest, nvd

SOURCES = ("kev", "cvss", "epss", "incidents")
NVD_RECENT_DAYS = 7  # 평소에는 최근 7일 안에 수정된 것만 받는다 (처음이거나 --nvd-full이면 전체)

UPSERTS = {
    nvd.SOURCE: db.upsert_cvss,
    epss.SOURCE: db.upsert_epss,
    incidents.SOURCE: db.upsert_incidents,
}


def _run_source(conn, name, dt, fetch, nvd_full, now):
    if name == "kev":
        kwargs = {"fetch": fetch} if fetch else {}
        return collector.collect(conn, dt=dt, **kwargs)
    if name == "cvss":
        first_time = db.count_rows(conn, "cvss_scores") == 0
        since = None if (nvd_full or first_time) else now - timedelta(days=NVD_RECENT_DAYS)
        fetch = fetch or (lambda: nvd.fetch(since=since, until=now))
        return ingest.run(conn, nvd.SOURCE, fetch, nvd.clean, db.upsert_cvss, dt)
    if name == "epss":
        ids = db.cve_ids(conn)
        fetch = fetch or (lambda: epss.fetch(ids))
        return ingest.run(conn, epss.SOURCE, fetch, epss.clean, db.upsert_epss, dt)
    if name == "incidents":
        fetch = fetch or incidents.fetch
        return ingest.run(conn, incidents.SOURCE, fetch, incidents.clean, db.upsert_incidents, dt)
    raise ValueError(f"알 수 없는 출처: {name}")


def run_all(conn, only=None, nvd_full=False, fetchers=None, dt=None, now=None):
    """출처별 결과를 {이름: 요약 또는 {"error": 메시지}} 로 돌려준다. fetchers는 테스트에서 가짜를 넣는 용도."""
    dt = dt or ingest.today()
    now = now or datetime.now(UTC)
    fetchers = fetchers or {}
    db.init_schema(conn)
    results = {}
    for name in only or SOURCES:
        try:
            results[name] = _run_source(conn, name, dt, fetchers.get(name), nvd_full, now)
        except Exception as error:  # noqa: BLE001  한 출처의 실패가 다른 출처를 막지 않게 한다
            conn.rollback()
            results[name] = {"error": f"{type(error).__name__}: {error}"}
    return results


def reload_all(conn, dt):
    """clean 파일에서 DB를 다시 채운다. 파일이 없는 출처는 오류로 기록한다."""
    db.init_schema(conn)
    results = {}
    try:
        results["kev"] = {"saved": collector.load(conn, dt)}
    except Exception as error:  # noqa: BLE001  파일이 없는 출처는 오류로 기록하고 계속한다
        conn.rollback()
        results["kev"] = {"error": f"{type(error).__name__}: {error}"}
    for source, upsert in UPSERTS.items():
        try:
            results[source] = {"saved": ingest.reload(conn, source, upsert, dt)}
        except Exception as error:  # noqa: BLE001
            conn.rollback()
            results[source] = {"error": f"{type(error).__name__}: {error}"}
    return results


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", help=f"쉼표로 구분한 출처 ({', '.join(SOURCES)})")
    parser.add_argument("--nvd-full", action="store_true", help="NVD를 전체 다시 받는다")
    parser.add_argument("--reload", metavar="DT", help="내려받지 않고 DT 날짜의 clean 파일로 DB만 복구한다")
    args = parser.parse_args(argv)

    only = args.only.split(",") if args.only else None
    if only and any(name not in SOURCES for name in only):
        parser.error(f"--only는 {', '.join(SOURCES)} 중에서 고르세요.")

    conn = db.connect()
    try:
        if args.reload:
            results = reload_all(conn, args.reload)
        else:
            results = run_all(conn, only=only, nvd_full=args.nvd_full)
    finally:
        conn.close()

    print(json.dumps(results, ensure_ascii=False, indent=2))
    return 1 if any("error" in result for result in results.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
