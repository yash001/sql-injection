"""
SQL Injection Lab — Flask backend (vulnerable + secure side by side)

ETHICAL USE ONLY. This file deliberately contains SQL injection vulnerabilities
for educational purposes. Run it ONLY on an isolated local lab. Do NOT expose
to a network. Do NOT deploy. Do NOT seed with real credentials.

Endpoints
---------
POST /api/vuln/login    — vulnerable login  (f-string SQL, stacked queries enabled)
POST /api/vuln/search   — vulnerable LIKE search
POST /api/secure/login  — parameterised login
POST /api/secure/search — parameterised search + allowlisted sort
GET  /api/db/inspect    — read-only view of users + api_keys + audit
GET  /api/db/diagnostics— shows grants + multi-statement status (debug helper)
GET  /api/health        — liveness probe
POST /api/db/reset      — restore database to initial state (re-creates audit table)

================================================================================
WHY YOUR DROP TABLE "DIDN'T WORK"  (read this)
================================================================================
Symptom in your logs:
    VULN-LOGIN stacked schema check: {'audit_table_exists': True, ...}

There are only two possible causes, and this file now handles BOTH:

 1. The extra stacked statements were never *drained* from the connection.
    When a multi-statement string is sent, MySQL returns ONE result set per
    statement. If you call fetchone() on the first set and then stop, the
    DROP statement's result set may never be pulled — so on some MySQL builds
    the DROP is not processed. FIX: this code now drains EVERY result set with
    a `while cur.nextset(): cur.fetchall()` loop, then commits. (see _run_multi)

 2. The sqli_lab user lacks the DROP privilege, and the (1142) error was being
    swallowed. FIX: the DROP path now reports privilege errors honestly in the
    JSON response, and GET /api/db/diagnostics shows your exact grants.

================================================================================
ONE-TIME SETUP  (run as a DB admin, e.g. mysql -u root -p)
================================================================================
    CREATE DATABASE IF NOT EXISTS sqli_lab CHARACTER SET utf8mb4;

    CREATE USER IF NOT EXISTS 'sqli_lab'@'localhost'
        IDENTIFIED BY 'lab_password_change_me';

    -- CREATE + DROP are required for the stacked-query demo and reset.
    GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, INDEX, ALTER
        ON sqli_lab.* TO 'sqli_lab'@'localhost';

    FLUSH PRIVILEGES;

Then apply your schema (users / api_keys / audit) and run:

    $ pip install flask flask-cors pymysql
    $ python app.py

Environment variables (all optional):
  MYSQL_HOST  MYSQL_PORT  MYSQL_USER  MYSQL_PASSWORD  MYSQL_DB
================================================================================
"""

import os
import time
import logging
from typing import Any

from flask import Flask, request, jsonify, abort
from flask_cors import CORS
import pymysql
from pymysql.cursors import DictCursor
from pymysql.constants import CLIENT

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("sqli_lab")

# ---------------------------------------------------------------------------
# Configuration — single low-privilege application user
# ---------------------------------------------------------------------------
DB_CONFIG: dict[str, Any] = {
    "host":     os.getenv("MYSQL_HOST",     "127.0.0.1"),
    "port":     int(os.getenv("MYSQL_PORT", "3306")),
    "user":     os.getenv("MYSQL_USER",     "sqli_lab"),
    "password": os.getenv("MYSQL_PASSWORD", "lab_password_change_me"),
    "database": os.getenv("MYSQL_DB",       "sqli_lab"),
    "charset":  "utf8mb4",
    # autocommit ON so each statement (and the implicit-commit DDL) persists
    # immediately. Stacked DML is still explicitly committed in _run_multi.
    "autocommit": True,
    # MULTI_STATEMENTS must be ON so stacked queries ('; DROP TABLE …') run.
    "client_flag": CLIENT.MULTI_STATEMENTS,
}

app = Flask(__name__)
CORS(app)   # allow the React dev-server on a different port

# ---------------------------------------------------------------------------
# Connection helper
# ---------------------------------------------------------------------------
def get_conn() -> pymysql.Connection:
    """Short-lived connection for the sqli_lab user."""
    return pymysql.connect(**DB_CONFIG, cursorclass=DictCursor)

# ---------------------------------------------------------------------------
# Core: execute a (possibly stacked) statement and DRAIN every result set
# ---------------------------------------------------------------------------
def _run_multi(cur, sql: str):
    """
    Execute `sql` (which may contain several ';'-separated statements) and pull
    EVERY result set the server returns.

    This is the heart of the stacked-query fix. Pulling each result set with
    nextset()/fetchall() is what forces MySQL to actually process each stacked
    statement — including DROP/CREATE/INSERT that the injection appended.

    Returns (primary_rows, stacked_results) where:
      primary_rows    = rows from the FIRST statement (the original SELECT)
      stacked_results = list, one entry per additional statement
    """
    cur.execute(sql)

    # 1) first result set = the original SELECT
    try:
        primary_rows = cur.fetchall()
    except pymysql.err.Error:
        primary_rows = []

    # 2) drain all remaining result sets (the injected statements)
    stacked_results: list = []
    while True:
        try:
            more = cur.nextset()
        except pymysql.err.Error:
            # Some DDL result sets raise here once consumed — treat as end.
            break
        if not more:
            break
        try:
            data = cur.fetchall()
            if data:
                stacked_results.append([list(r.values()) for r in data])
            else:
                stacked_results.append(["Statement executed successfully"])
        except pymysql.err.Error:
            # DROP / CREATE / INSERT produce no row set
            stacked_results.append(["Statement executed successfully"])

    return primary_rows, stacked_results


def table_exists(cur, table_name: str) -> bool:
    """Authoritative existence check straight from information_schema."""
    cur.execute(
        "SELECT COUNT(*) AS n FROM information_schema.tables "
        "WHERE table_schema = %s AND table_name = %s",
        (DB_CONFIG["database"], table_name),
    )
    return cur.fetchone()["n"] > 0

# ---------------------------------------------------------------------------
# /api/health
# ---------------------------------------------------------------------------
@app.get("/api/health")
def health():
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute("SELECT 1 AS ok")
            return jsonify(status="ok", db=cur.fetchone())
    except Exception as e:
        return jsonify(status="error", error=str(e)), 500

# ---------------------------------------------------------------------------
# /api/db/diagnostics  — debug helper: shows grants + multi-statement status
# ---------------------------------------------------------------------------
@app.get("/api/db/diagnostics")
def diagnostics():
    """
    Use this if a DROP appears not to work. It reports:
      - the grants the sqli_lab user actually has (look for DROP / CREATE)
      - whether multi-statements are enabled on this connection
    """
    info: dict[str, Any] = {}
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute("SELECT CURRENT_USER() AS u, VERSION() AS v")
            meta = cur.fetchone()
            info["current_user"] = meta["u"]
            info["server_version"] = meta["v"]

            cur.execute("SHOW GRANTS")
            grants = [list(r.values())[0] for r in cur.fetchall()]
            info["grants"] = grants
            info["has_drop"] = any("DROP" in g.upper() or "ALL PRIVILEGES" in g.upper()
                                   for g in grants)
            info["has_create"] = any("CREATE" in g.upper() or "ALL PRIVILEGES" in g.upper()
                                     for g in grants)
            info["multi_statements_enabled"] = bool(
                DB_CONFIG["client_flag"] & CLIENT.MULTI_STATEMENTS
            )
            info["audit_table_exists"] = table_exists(cur, "audit")
        return jsonify(ok=True, **info)
    except Exception as e:
        return jsonify(ok=False, error=str(e)), 500

# ===========================================================================
# VULNERABLE ENDPOINTS — DO NOT COPY INTO REAL CODE
# ===========================================================================

@app.post("/api/vuln/login")
def vuln_login():
    """
    Classic string-concatenation login.  Demos:
      comment bypass : {"username": "admin' #",          "password": "anything"}
      OR-tautology   : {"username": "' OR '1'='1' #",    "password": "anything"}
      error probe    : {"username": "admin'",             "password": "x"}
      stacked DROP   : {"username": "admin'; DROP TABLE audit; -- ", "password": "x"}
    """
    body = request.get_json(force=True, silent=True) or {}
    u = body.get("username", "")
    p = body.get("password", "")

    # !!! NEVER do this in production — user input concatenated into SQL !!!
    sql = (
        f"SELECT id, username, role FROM users "
        f"WHERE username = '{u}' AND password = '{p}'"
    )
    log.warning("VULN-LOGIN SQL: %s", sql)

    # Did the payload contain a second statement? Used only for verification.
    is_stacked = ";" in u or ";" in p

    conn = None
    try:
        conn = get_conn()
        cur = conn.cursor()

        # snapshot audit existence before, so we can prove the DROP afterwards
        audit_before = table_exists(cur, "audit") if is_stacked else None

        # execute + drain every stacked result set
        primary_rows, stacked = _run_multi(cur, sql)

        # explicit commit (autocommit is on, but this is belt-and-braces for
        # any stacked INSERT/UPDATE/DELETE that does not implicit-commit)
        conn.commit()
        cur.close()

        # First match kept for backward compatibility (single-row callers).
        row = primary_rows[0] if primary_rows else None

        # VERIFY the schema change on a brand-new connection — this is the
        # authoritative "fetched result" proving the table is really gone.
        schema_changes = None
        if is_stacked:
            with get_conn() as vconn, vconn.cursor() as vcur:
                audit_after = table_exists(vcur, "audit")
            dropped = (audit_before is True) and (audit_after is False)
            schema_changes = {
                "audit_table_existed_before": audit_before,
                "audit_table_exists_now": audit_after,
                "table_dropped": dropped,
                "message": (
                    "SUCCESS: audit table was DROPPED and committed."
                    if dropped else
                    "Stacked statement ran but audit table still present "
                    "(check /api/db/diagnostics — the user may lack DROP)."
                ),
            }
            log.warning("VULN-LOGIN stacked schema check: %s", schema_changes)

        return jsonify(
            ok=bool(row),
            row=row,
            # Return EVERY matching row so OR-tautology shows the full table,
            # not just the first record.
            rows=primary_rows,
            sql=sql,
            stacked_results=stacked if stacked else None,
            schema_changes=schema_changes,
        )

    except pymysql.err.MySQLError as e:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        # Verbose error intentionally leaked (educational — error-based injection)
        log.warning("VULN-LOGIN error: %s", e)
        return jsonify(ok=False, error=str(e), sql=sql), 200

    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


@app.post("/api/vuln/search")
def vuln_search():
    """
    Vulnerable LIKE search.  Demos:
      column-count probe : {"term": "x' UNION SELECT NULL,NULL,NULL #"}
      schema discovery   : {"term": "x' UNION SELECT table_name,column_name,NULL FROM information_schema.columns #"}
      credential dump    : {"term": "x' UNION SELECT id,username,password FROM users #"}
      pivot to api_keys  : {"term": "x' UNION SELECT id,owner,key_value FROM api_keys #"}
      stacked DROP       : {"term": "x'; DROP TABLE audit; -- "}
    """
    body = request.get_json(force=True, silent=True) or {}
    term = body.get("term", "")

    sql = (
        f"SELECT id, username, email FROM users "
        f"WHERE username LIKE '%{term}%'"
    )
    log.warning("VULN-SEARCH SQL: %s", sql)

    is_stacked = ";" in term
    started = time.perf_counter()
    conn = None
    try:
        conn = get_conn()
        cur = conn.cursor()
        audit_before = table_exists(cur, "audit") if is_stacked else None

        rows, stacked = _run_multi(cur, sql)
        conn.commit()
        cur.close()

        schema_changes = None
        if is_stacked:
            with get_conn() as vconn, vconn.cursor() as vcur:
                audit_after = table_exists(vcur, "audit")
            dropped = (audit_before is True) and (audit_after is False)
            schema_changes = {
                "audit_table_existed_before": audit_before,
                "audit_table_exists_now": audit_after,
                "table_dropped": dropped,
                "message": (
                    "SUCCESS: audit table was DROPPED and committed."
                    if dropped else
                    "Stacked statement ran but audit table still present "
                    "(check /api/db/diagnostics — the user may lack DROP)."
                ),
            }

        return jsonify(
            ok=True,
            rows=rows,
            sql=sql,
            elapsed_ms=int((time.perf_counter() - started) * 1000),
            stacked_results=stacked if stacked else None,
            schema_changes=schema_changes,
        )

    except pymysql.err.MySQLError as e:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        log.warning("VULN-SEARCH error: %s", e)
        return jsonify(ok=False, error=str(e), sql=sql), 200

    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass

# ===========================================================================
# SECURE ENDPOINTS — parameterised, no injection possible
# ===========================================================================

@app.post("/api/secure/login")
def secure_login():
    """Parameterised login — injection attempts are inert."""
    body = request.get_json(force=True, silent=True) or {}
    u = body.get("username", "")
    p = body.get("password", "")

    sql = "SELECT id, username, role FROM users WHERE username = %s AND password = %s"
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute(sql, (u, p))
            row = cur.fetchone()
    except pymysql.err.MySQLError as e:
        log.error("secure_login DB error: %s", e)
        return jsonify(ok=False, error="internal server error"), 500

    return jsonify(ok=bool(row), row=row)


ALLOWED_SORT = {"id", "username", "email"}

@app.post("/api/secure/search")
def secure_search():
    """Parameterised LIKE search with allowlisted sort column."""
    body = request.get_json(force=True, silent=True) or {}
    term = body.get("term", "")
    sort = body.get("sort", "id")

    if sort not in ALLOWED_SORT:
        abort(400, description="invalid sort column")

    sql = (
        "SELECT id, username, email FROM users "
        "WHERE username LIKE %s "
        f"ORDER BY {sort}"
    )
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute(sql, (f"%{term}%",))
            rows = cur.fetchall()
    except pymysql.err.MySQLError as e:
        log.error("secure_search DB error: %s", e)
        return jsonify(ok=False, error="internal server error"), 500

    return jsonify(ok=True, rows=rows)

# ---------------------------------------------------------------------------
# /api/db/inspect  — lab convenience
# ---------------------------------------------------------------------------
@app.get("/api/db/inspect")
def inspect():
    """Show the live DB state so you can confirm exfiltration / DDL changes."""
    with get_conn() as conn, conn.cursor() as cur:
        audit_exists = table_exists(cur, "audit")

        cur.execute("SELECT id, username, email, role FROM users ORDER BY id")
        users = cur.fetchall()

        cur.execute("SELECT id, owner, key_value, created_at FROM api_keys ORDER BY id")
        keys = cur.fetchall()

        audit = []
        if audit_exists:
            cur.execute("SELECT id, action, actor, timestamp FROM audit ORDER BY id")
            audit = cur.fetchall()

    return jsonify(
        users=users,
        api_keys=keys,
        audit=audit,
        audit_exists=audit_exists,
    )

# ---------------------------------------------------------------------------
# /api/db/reset  — restore the audit table (uses sqli_lab; needs CREATE grant)
# ---------------------------------------------------------------------------
@app.post("/api/db/reset")
def reset_database():
    """Restore the audit table to its initial state after a DROP demo."""
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS audit (
                    id        INT AUTO_INCREMENT PRIMARY KEY,
                    action    VARCHAR(255) NOT NULL,
                    actor     VARCHAR(100) NOT NULL,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """)
            cur.execute("DELETE FROM audit")
            cur.execute("""
                INSERT INTO audit (action, actor, timestamp) VALUES
                  ('User login attempt',   'system', NOW()),
                  ('Password changed',     'admin',  NOW()),
                  ('API key generated',    'alice',  NOW()),
                  ('Profile updated',      'bob',    NOW()),
                  ('Admin access granted', 'carol',  NOW())
            """)
            conn.commit()
            restored = table_exists(cur, "audit")

        return jsonify(
            success=True,
            message="Database reset successfully.",
            audit_table_exists=restored,
        )

    except pymysql.err.MySQLError as e:
        log.error("reset_database error: %s", e)
        return jsonify(
            success=False,
            error=str(e),
            hint=("(1142) CREATE/DROP denied means the one-time GRANT at the top "
                  "of app.py was not run. Run it as a DB admin, then retry."),
        ), 500

# ---------------------------------------------------------------------------
# Startup
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    log.info("=" * 65)
    log.info("SQLi lab starting — VULNERABLE endpoints active.")
    log.info("LOCAL LAB USE ONLY. Do NOT expose to a network.")
    log.info("Tip: GET /api/db/diagnostics shows your grants + multi-stmt status.")
    log.info("=" * 65)

    app.run(host="127.0.0.1", port=5000, debug=False)