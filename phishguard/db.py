"""Storage for scan history.

SQLite is used by default so the app runs with zero setup. Set DB_ENGINE=mysql
(plus the DB_* settings) to store scans in MySQL instead.
"""

from __future__ import annotations

import json
import os
import sqlite3
import ssl
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from urllib.parse import parse_qs, unquote, urlparse

# A connection URL (mysql://user:pass@host:port/db), as Railway and most hosts provide.
DATABASE_URL = os.getenv("DATABASE_URL") or os.getenv("MYSQL_URL") or ""

ENGINE = (os.getenv("DB_ENGINE") or ("mysql" if DATABASE_URL.startswith("mysql") else "sqlite")).strip().lower()
SQLITE_PATH = os.getenv(
    "SQLITE_PATH",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "instance", "phishguard.db"),
)

if ENGINE == "mysql":
    import pymysql  # noqa: E402  (pure-Python MySQL driver, works on every Python version)

    DBError = pymysql.MySQLError
else:
    DBError = sqlite3.Error

_url_query = {}
if DATABASE_URL.startswith("mysql"):
    _u = urlparse(DATABASE_URL)
    _url_query = {k.lower(): v[0].lower() for k, v in parse_qs(_u.query).items()}
    MYSQL_CONFIG = {
        "host": _u.hostname or "localhost",
        "user": unquote(_u.username or "root"),
        "password": unquote(_u.password or ""),
        "database": (_u.path or "/").lstrip("/") or "phishing_detector",
        "port": _u.port or 3306,
    }
else:
    MYSQL_CONFIG = {
        "host": os.getenv("DB_HOST", "localhost"),
        "user": os.getenv("DB_USER", "root"),
        "password": os.getenv("DB_PASSWORD", ""),
        "database": os.getenv("DB_NAME", "phishing_detector"),
        "port": int(os.getenv("DB_PORT", "3306")),
    }

LEVEL_ORDER = ("Low Risk", "Suspicious", "High Risk")


def _mysql_tls():
    """TLS for hosted MySQL (TiDB Cloud, Aiven, PlanetScale…). Off for a local server.

    DB_SSL=true (or ?ssl-mode=REQUIRED / ?ssl=true in the URL) turns it on.
    DB_SSL_CA may hold a CA file path or the PEM text; otherwise the system CAs are used.
    DB_SSL_VERIFY=false keeps encryption but skips certificate checks.
    """
    wanted = os.getenv("DB_SSL", "").lower() in ("1", "true", "yes", "required") or \
        _url_query.get("ssl-mode") in ("required", "verify_ca", "verify_identity") or \
        _url_query.get("ssl") in ("true", "1", "required")
    if not wanted:
        return None
    ca = os.getenv("DB_SSL_CA", "").strip()
    if ca.startswith("-----BEGIN"):
        ctx = ssl.create_default_context(cadata=ca)
    elif ca:
        ctx = ssl.create_default_context(cafile=ca)
    else:
        ctx = ssl.create_default_context()
    if os.getenv("DB_SSL_VERIFY", "true").lower() in ("0", "false", "no"):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


@contextmanager
def connection():
    if ENGINE == "mysql":
        conn = pymysql.connect(**MYSQL_CONFIG, charset="utf8mb4", connect_timeout=10, ssl=_mysql_tls())
    else:
        os.makedirs(os.path.dirname(SQLITE_PATH), exist_ok=True)
        conn = sqlite3.connect(SQLITE_PATH)
        conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _sql(statement: str) -> str:
    return statement.replace("?", "%s") if ENGINE == "mysql" else statement


def _rows(cursor) -> list[dict]:
    if ENGINE == "mysql":
        cols = [c[0] for c in cursor.description]
        return [dict(zip(cols, r)) for r in cursor.fetchall()]
    return [dict(r) for r in cursor.fetchall()]


def query(statement: str, params: tuple = (), fetch: bool = True):
    with connection() as conn:
        cursor = conn.cursor()
        cursor.execute(_sql(statement), params)
        result = _rows(cursor) if fetch else cursor.lastrowid
        cursor.close()
        return result


def init_db() -> None:
    if ENGINE == "mysql":
        ddl = """
            CREATE TABLE IF NOT EXISTS scans (
                id INT AUTO_INCREMENT PRIMARY KEY,
                url VARCHAR(2048) NOT NULL,
                domain VARCHAR(255),
                risk_score INT NOT NULL,
                risk_level VARCHAR(20) NOT NULL,
                reasons TEXT,
                details MEDIUMTEXT,
                scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_scanned_at (scanned_at)
            )"""
    else:
        ddl = """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                domain TEXT,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                reasons TEXT,
                details TEXT,
                scanned_at TEXT NOT NULL
            )"""
    query(ddl, fetch=False)
    # Upgrade tables created by the first version of the project.
    for column, kind in (("domain", "VARCHAR(255)"), ("details", "MEDIUMTEXT" if ENGINE == "mysql" else "TEXT")):
        try:
            query(f"ALTER TABLE scans ADD COLUMN {column} {kind}", fetch=False)
        except DBError:
            pass  # column already exists


def _clean(row: dict) -> dict:
    value = row.get("scanned_at")
    if isinstance(value, datetime):
        value = value.strftime("%Y-%m-%d %H:%M:%S")
    if value:
        row["scanned_at"] = str(value).replace(" ", "T") + "Z"
    return row


def save_scan(result: dict) -> int:
    return query(
        "INSERT INTO scans (url, domain, risk_score, risk_level, reasons, details, scanned_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            result["url"],
            result["anatomy"]["domain"],
            result["risk_score"],
            result["risk_level"],
            "\n".join(result["reasons"]),
            json.dumps(result),
            _now(),
        ),
        fetch=False,
    )


def list_scans(page: int = 1, per_page: int = 10, search: str = "", level: str = "") -> dict:
    where, params = [], []
    if search:
        where.append("url LIKE ?")
        params.append(f"%{search}%")
    if level in LEVEL_ORDER:
        where.append("risk_level = ?")
        params.append(level)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total = query(f"SELECT COUNT(*) AS n FROM scans{clause}", tuple(params))[0]["n"]
    offset = (page - 1) * per_page
    rows = query(
        f"SELECT id, url, domain, risk_score, risk_level, scanned_at FROM scans{clause} "
        f"ORDER BY scanned_at DESC, id DESC LIMIT {int(per_page)} OFFSET {int(offset)}",
        tuple(params),
    )
    return {
        "items": [_clean(r) for r in rows],
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": max(1, -(-total // per_page)),
    }


def all_scans() -> list[dict]:
    rows = query("SELECT id, url, domain, risk_score, risk_level, reasons, scanned_at FROM scans ORDER BY scanned_at DESC, id DESC")
    return [_clean(r) for r in rows]


def get_scan(scan_id: int) -> dict | None:
    rows = query("SELECT * FROM scans WHERE id = ?", (scan_id,))
    if not rows:
        return None
    row = _clean(rows[0])
    details = json.loads(row.pop("details") or "null")
    if details is None:  # rows saved by the first version have no details
        details = {
            "url": row["url"], "risk_score": row["risk_score"], "risk_level": row["risk_level"],
            "reasons": (row.get("reasons") or "").split("\n"), "checks": [], "anatomy": None,
        }
    details.update({"id": row["id"], "scanned_at": row["scanned_at"]})
    return details


def delete_scan(scan_id: int) -> bool:
    with connection() as conn:
        cursor = conn.cursor()
        cursor.execute(_sql("DELETE FROM scans WHERE id = ?"), (scan_id,))
        deleted = cursor.rowcount > 0
        cursor.close()
    return deleted


def clear_scans() -> None:
    query("DELETE FROM scans", fetch=False)


def stats(days: int = 14) -> dict:
    totals = query("SELECT COUNT(*) AS n, AVG(risk_score) AS avg FROM scans")[0]
    by_level = {lvl: 0 for lvl in LEVEL_ORDER}
    for r in query("SELECT risk_level, COUNT(*) AS n FROM scans GROUP BY risk_level"):
        by_level[r["risk_level"]] = int(r["n"])

    since = (datetime.now(timezone.utc) - timedelta(days=days - 1)).strftime("%Y-%m-%d")
    day_expr = "DATE(scanned_at)" if ENGINE == "mysql" else "substr(scanned_at, 1, 10)"
    daily = {}
    for r in query(
        f"SELECT {day_expr} AS day, risk_level, COUNT(*) AS n FROM scans "
        f"WHERE scanned_at >= ? GROUP BY {day_expr}, risk_level",
        (since,),
    ):
        daily.setdefault(str(r["day"]), {})[r["risk_level"]] = int(r["n"])
    timeline = []
    for i in range(days):
        day = (datetime.now(timezone.utc) - timedelta(days=days - 1 - i)).strftime("%Y-%m-%d")
        counts = daily.get(day, {})
        timeline.append({"day": day, **{lvl: counts.get(lvl, 0) for lvl in LEVEL_ORDER}})

    top_domains = query(
        "SELECT domain, COUNT(*) AS n, MAX(risk_score) AS max_score FROM scans "
        "WHERE domain IS NOT NULL GROUP BY domain ORDER BY n DESC, max_score DESC LIMIT 6"
    )

    check_counts: dict[str, dict] = {}
    for r in query("SELECT details FROM scans WHERE details IS NOT NULL ORDER BY scanned_at DESC LIMIT 500"):
        for c in json.loads(r["details"]).get("checks", []):
            if not c["passed"]:
                entry = check_counts.setdefault(c["id"], {"title": c["title"], "category": c["category"], "n": 0})
                entry["n"] += 1
    top_checks = sorted(check_counts.values(), key=lambda e: -e["n"])[:6]

    return {
        "total": int(totals["n"] or 0),
        "average_score": round(float(totals["avg"] or 0), 1),
        "by_level": by_level,
        "timeline": timeline,
        "top_domains": [{"domain": d["domain"], "count": int(d["n"]), "max_score": int(d["max_score"])} for d in top_domains],
        "top_checks": top_checks,
    }
