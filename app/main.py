from datetime import UTC, date, datetime, timedelta
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from psycopg import Connection

from app import dashboard, db

app = FastAPI(title="vuln-digest-api")

_schema_ready = False  # 프로세스당 한 번만 테이블을 만든다 (수집을 아직 안 돌린 DB에서도 화면이 뜨게)


def get_conn():
    global _schema_ready
    conn = db.connect()
    try:
        if not _schema_ready:
            db.init_schema(conn)
            _schema_ready = True
        yield conn
    finally:
        conn.close()


def resolve_range(start, end):
    """기간을 정한다. 안 주면 오늘까지 최근 30일. 잘못된 기간이면 422."""
    end = end or datetime.now(UTC).date()
    start = start or end - timedelta(days=29)
    if start > end:
        raise HTTPException(status_code=422, detail="from은 to보다 늦을 수 없습니다.")
    if (end - start).days + 1 > dashboard.MAX_RANGE_DAYS:
        raise HTTPException(status_code=422, detail=f"기간은 {dashboard.MAX_RANGE_DAYS}일까지만 조회할 수 있습니다.")
    return start, end


FromDate = Annotated[date | None, Query(alias="from")]
ToDate = Annotated[date | None, Query()]


@app.get("/health")
# 아래의 함수가 /health 경로로 들어오는 GET 요청 처리,
# 돌려준 dict나 list가 JSON으로 변환
def health():
    return {"status": "ok"}


@app.get("/api/dashboard")
def dashboard_data(
    conn: Annotated[Connection, Depends(get_conn)],
    start: FromDate = None,
    to: ToDate = None,
):
    start, end = resolve_range(start, to)
    return dashboard.build(conn, start, end)


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(
    conn: Annotated[Connection, Depends(get_conn)],
    start: FromDate = None,
    to: ToDate = None,
    report: bool = False,
):
    start, end = resolve_range(start, to)
    data = dashboard.build(conn, start, end)
    today = datetime.now(UTC).date()
    return dashboard.render(data, today, first=dashboard.first_date(conn), report=report)


@app.get("/vulnerabilities/recent")
def recent_vulnerabilities(
    conn: Annotated[Connection, Depends(get_conn)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
):
    return db.recent(conn, limit=limit)


@app.get("/vulnerabilities/{cve_id}")
def get_vulnerability(
    cve_id: str,
    conn: Annotated[Connection, Depends(get_conn)],
):
    item = db.get_by_id(conn, cve_id.upper())
    if item is None:
        raise HTTPException(status_code=404, detail="not found")
    return item
