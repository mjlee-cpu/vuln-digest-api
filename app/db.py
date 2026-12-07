"""PostgreSQL 저장과 조회.

정제된 항목(app.cleaner의 결과)을 DB에 넣고 꺼낸다.
접속 주소는 환경변수 DATABASE_URL로 받는다.
"""

import os
from datetime import date, datetime

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

SCHEMA = """
CREATE TABLE IF NOT EXISTS vulnerabilities (
    cve_id          TEXT PRIMARY KEY,
    vendor          TEXT NOT NULL,
    product         TEXT NOT NULL,
    name            TEXT NOT NULL,
    description     TEXT NOT NULL,
    added_on        DATE NOT NULL,
    due_date        DATE,
    required_action TEXT NOT NULL,
    ransomware_use  BOOLEAN NOT NULL,
    cwes            TEXT[] NOT NULL,
    links           JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_added_on
    ON vulnerabilities (added_on DESC);
-- 처음 수집한 시각. 갱신(upsert) 때 바꾸지 않는다.
ALTER TABLE vulnerabilities
    ADD COLUMN IF NOT EXISTS first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now();

CREATE TABLE IF NOT EXISTS cvss_scores (
    cve_id       TEXT PRIMARY KEY,
    cvss_version TEXT NOT NULL,
    base_score   NUMERIC(3, 1) NOT NULL,
    severity     TEXT,
    vector       TEXT,
    published_on DATE,
    modified_on  DATE
);

CREATE TABLE IF NOT EXISTS epss_scores (
    cve_id     TEXT PRIMARY KEY,
    epss       DOUBLE PRECISION NOT NULL,
    percentile DOUBLE PRECISION NOT NULL,
    scored_on  DATE NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    url           TEXT PRIMARY KEY,
    source        TEXT NOT NULL,
    title         TEXT NOT NULL,
    summary       TEXT NOT NULL,
    published_at  TIMESTAMPTZ NOT NULL,
    cves          TEXT[] NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_incidents_published_at
    ON incidents (published_at DESC);
"""

UPSERT_CVSS = """
INSERT INTO cvss_scores (
    cve_id, cvss_version, base_score, severity, vector, published_on, modified_on
) VALUES (
    %(cveId)s, %(cvssVersion)s, %(baseScore)s, %(severity)s, %(vector)s,
    %(publishedOn)s, %(modifiedOn)s
)
ON CONFLICT (cve_id) DO UPDATE SET
    cvss_version = EXCLUDED.cvss_version,
    base_score = EXCLUDED.base_score,
    severity = EXCLUDED.severity,
    vector = EXCLUDED.vector,
    published_on = EXCLUDED.published_on,
    modified_on = EXCLUDED.modified_on
"""

UPSERT_EPSS = """
INSERT INTO epss_scores (cve_id, epss, percentile, scored_on)
VALUES (%(cveId)s, %(epss)s, %(percentile)s, %(scoredOn)s)
ON CONFLICT (cve_id) DO UPDATE SET
    epss = EXCLUDED.epss,
    percentile = EXCLUDED.percentile,
    scored_on = EXCLUDED.scored_on
"""

UPSERT_INCIDENT = """
INSERT INTO incidents (url, source, title, summary, published_at, cves)
VALUES (%(url)s, %(source)s, %(title)s, %(summary)s, %(publishedAt)s, %(cves)s)
ON CONFLICT (url) DO UPDATE SET
    source = EXCLUDED.source,
    title = EXCLUDED.title,
    summary = EXCLUDED.summary,
    published_at = EXCLUDED.published_at,
    cves = EXCLUDED.cves
"""

COUNTABLE_TABLES = ("vulnerabilities", "cvss_scores", "epss_scores", "incidents")

UPSERT = """
INSERT INTO vulnerabilities (
    cve_id, vendor, product, name, description, added_on, due_date,
    required_action, ransomware_use, cwes, links
) VALUES (
    %(cveId)s, %(vendor)s, %(product)s, %(name)s, %(description)s,
    %(addedOn)s, %(dueDate)s, %(requiredAction)s, %(ransomwareUse)s,
    %(cwes)s, %(links)s
)
ON CONFLICT (cve_id) DO UPDATE SET
    vendor = EXCLUDED.vendor,
    product = EXCLUDED.product,
    name = EXCLUDED.name,
    description = EXCLUDED.description,
    added_on = EXCLUDED.added_on,
    due_date = EXCLUDED.due_date,
    required_action = EXCLUDED.required_action,
    ransomware_use = EXCLUDED.ransomware_use,
    cwes = EXCLUDED.cwes,
    links = EXCLUDED.links
"""

COLUMNS = (
    "cve_id AS \"cveId\", vendor, product, name, description, "
    "added_on AS \"addedOn\", due_date AS \"dueDate\", "
    "required_action AS \"requiredAction\", "
    "ransomware_use AS \"ransomwareUse\", cwes, links"
)


def connect(url=None):
    """DB에 연결한다. url이 없으면 환경변수 DATABASE_URL을 쓴다."""
    url = url or os.environ.get("DATABASE_URL")
    if not url:
        raise RuntimeError("DATABASE_URL 환경변수가 필요합니다.")
    return psycopg.connect(url, row_factory=dict_row)


def init_schema(conn):
    """테이블이 없으면 만든다. 여러 번 실행해도 안전하다."""
    conn.execute(SCHEMA)
    conn.commit()


def _to_date(value):
    return date.fromisoformat(value) if value else None


def upsert_items(conn, items):
    """항목을 저장한다. 같은 CVE가 있으면 내용을 갱신한다. 처리한 개수를 돌려준다."""
    count = 0
    with conn.cursor() as cur:
        for item in items:
            params = dict(
                item,
                addedOn=_to_date(item["addedOn"]),
                dueDate=_to_date(item.get("dueDate")),
                links=Jsonb(item["links"]),
            )
            cur.execute(UPSERT, params)
            count += 1
    conn.commit()
    return count


def _upsert_rows(conn, sql, rows):
    with conn.cursor() as cur:
        cur.executemany(sql, rows)
    conn.commit()
    return len(rows)


def upsert_cvss(conn, items):
    """CVSS 점수를 저장한다. 같은 CVE가 있으면 갱신한다. 처리한 개수를 돌려준다."""
    rows = [
        dict(
            item,
            publishedOn=_to_date(item.get("publishedOn")),
            modifiedOn=_to_date(item.get("modifiedOn")),
        )
        for item in items
    ]
    return _upsert_rows(conn, UPSERT_CVSS, rows)


def upsert_epss(conn, items):
    """EPSS 점수를 저장한다. 같은 CVE가 있으면 최신 값으로 갱신한다."""
    rows = [dict(item, scoredOn=_to_date(item["scoredOn"])) for item in items]
    return _upsert_rows(conn, UPSERT_EPSS, rows)


def upsert_incidents(conn, items):
    """보안사고 기사를 저장한다. 같은 주소가 있으면 갱신하되 처음 수집한 시각은 그대로 둔다."""
    rows = [dict(item, publishedAt=datetime.fromisoformat(item["publishedAt"])) for item in items]
    return _upsert_rows(conn, UPSERT_INCIDENT, rows)


def cve_ids(conn):
    """KEV 테이블에 있는 모든 CVE ID."""
    rows = conn.execute("SELECT cve_id FROM vulnerabilities ORDER BY cve_id").fetchall()
    return [row["cve_id"] for row in rows]


def count_rows(conn, table):
    """테이블의 행 수. 정해진 테이블 이름만 허용한다."""
    if table not in COUNTABLE_TABLES:
        raise ValueError(f"알 수 없는 테이블: {table}")
    return conn.execute(f"SELECT count(*) AS n FROM {table}").fetchone()["n"]


def _to_output(row):
    if row is None:
        return None
    out = dict(row)
    out["addedOn"] = out["addedOn"].isoformat()
    out["dueDate"] = out["dueDate"].isoformat() if out["dueDate"] else None
    return out


def recent(conn, limit=50):
    """최근에 추가된 순서로 최대 limit개를 돌려준다."""
    rows = conn.execute(
        f"SELECT {COLUMNS} FROM vulnerabilities "
        "ORDER BY added_on DESC, cve_id DESC LIMIT %s",
        (limit,),
    ).fetchall()
    return [_to_output(row) for row in rows]


def get_by_id(conn, cve_id):
    """CVE ID로 한 건을 찾는다. 없으면 None."""
    row = conn.execute(
        f"SELECT {COLUMNS} FROM vulnerabilities WHERE cve_id = %s",
        (cve_id,),
    ).fetchone()
    return _to_output(row)
