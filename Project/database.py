"""
Adaptive SSRF Guardian - SQLite Database Layer
5 tables: request_logs, alerts, baseline_domains, attacker_sessions, honeypot_interactions
"""

import sqlite3
import json
import threading
from datetime import datetime
import config

_local = threading.local()


def _get_conn():
    """Return a thread-local SQLite connection."""
    if not hasattr(_local, "conn") or _local.conn is None:
        _local.conn = sqlite3.connect(config.DATABASE_PATH, check_same_thread=False)
        _local.conn.row_factory = sqlite3.Row
        _local.conn.execute("PRAGMA journal_mode=WAL")
    return _local.conn


def init_db():
    """Create all tables if they don't exist."""
    conn = _get_conn()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS request_logs (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            url         TEXT NOT NULL,
            ip          TEXT DEFAULT '',
            resolved_ip TEXT DEFAULT '',
            method      TEXT DEFAULT 'GET',
            status_code INTEGER DEFAULT 0,
            response_time_ms REAL DEFAULT 0,
            risk_score  INTEGER DEFAULT 0,
            risk_level  TEXT DEFAULT 'LOW',
            blocked     INTEGER DEFAULT 0,
            details     TEXT DEFAULT '',
            timestamp   TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS alerts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            type        TEXT NOT NULL,
            severity    TEXT NOT NULL,
            risk_score  INTEGER DEFAULT 0,
            source_ip   TEXT DEFAULT '',
            details     TEXT DEFAULT '',
            timestamp   TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS baseline_domains (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            domain      TEXT UNIQUE NOT NULL,
            frequency   INTEGER DEFAULT 1,
            first_seen  TEXT NOT NULL,
            last_seen   TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS attacker_sessions (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            ip              TEXT NOT NULL,
            session_id      TEXT DEFAULT '',
            attempt_count   INTEGER DEFAULT 0,
            malicious_count INTEGER DEFAULT 0,
            classification  TEXT DEFAULT 'benign',
            first_seen      TEXT NOT NULL,
            last_activity   TEXT NOT NULL,
            is_banned       INTEGER DEFAULT 0,
            ban_expires     TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS honeypot_interactions (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            ip              TEXT NOT NULL,
            session_id      TEXT DEFAULT '',
            endpoint        TEXT NOT NULL,
            method          TEXT DEFAULT 'GET',
            headers_json    TEXT DEFAULT '{}',
            body_snippet    TEXT DEFAULT '',
            sequence_number INTEGER DEFAULT 1,
            timestamp       TEXT NOT NULL
        );
    """)
    conn.commit()


# ── Request Logs ─────────────────────────────────────────────

def log_request(url, ip="", resolved_ip="", method="GET", status_code=0,
                response_time_ms=0, risk_score=0, risk_level="LOW",
                blocked=False, details=""):
    conn = _get_conn()
    conn.execute(
        """INSERT INTO request_logs
           (url, ip, resolved_ip, method, status_code, response_time_ms,
            risk_score, risk_level, blocked, details, timestamp)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (url, ip, resolved_ip, method, status_code, response_time_ms,
         risk_score, risk_level, 1 if blocked else 0, details,
         datetime.utcnow().isoformat())
    )
    conn.commit()


def get_logs(limit=100):
    conn = _get_conn()
    rows = conn.execute(
        "SELECT * FROM request_logs ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(r) for r in rows]


# ── Alerts ───────────────────────────────────────────────────

def log_alert(alert_type, severity, risk_score=0, source_ip="", details=""):
    conn = _get_conn()
    conn.execute(
        """INSERT INTO alerts (type, severity, risk_score, source_ip, details, timestamp)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (alert_type, severity, risk_score, source_ip, details,
         datetime.utcnow().isoformat())
    )
    conn.commit()


def get_alerts(limit=100):
    conn = _get_conn()
    rows = conn.execute(
        "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(r) for r in rows]


# ── Baseline Domains ────────────────────────────────────────

def upsert_baseline_domain(domain):
    conn = _get_conn()
    now = datetime.utcnow().isoformat()
    existing = conn.execute(
        "SELECT id, frequency FROM baseline_domains WHERE domain = ?", (domain,)
    ).fetchone()
    if existing:
        conn.execute(
            "UPDATE baseline_domains SET frequency = frequency + 1, last_seen = ? WHERE id = ?",
            (now, existing["id"])
        )
    else:
        conn.execute(
            "INSERT INTO baseline_domains (domain, frequency, first_seen, last_seen) VALUES (?, 1, ?, ?)",
            (domain, now, now)
        )
    conn.commit()


def get_baseline_domains():
    conn = _get_conn()
    rows = conn.execute("SELECT * FROM baseline_domains").fetchall()
    return [dict(r) for r in rows]


def decay_baseline():
    """Halve frequency for domains not seen in the last decay window."""
    conn = _get_conn()
    conn.execute(
        """UPDATE baseline_domains SET frequency = MAX(1, frequency / 2)
           WHERE julianday('now') - julianday(last_seen) > ?""",
        (config.ANOMALY_BASELINE_DECAY_HOURS / 24.0,)
    )
    conn.commit()


# ── Attacker Sessions ───────────────────────────────────────

def upsert_attacker_session(ip, session_id="", is_malicious=False):
    conn = _get_conn()
    now = datetime.utcnow().isoformat()
    existing = conn.execute(
        "SELECT * FROM attacker_sessions WHERE ip = ?", (ip,)
    ).fetchone()

    if existing:
        new_attempt = existing["attempt_count"] + 1
        new_mal = existing["malicious_count"] + (1 if is_malicious else 0)

        if new_mal >= config.ESCALATION["block_after"]:
            classification = "malicious"
        elif new_mal >= config.ESCALATION["watchlist_after"]:
            classification = "suspicious"
        else:
            classification = "benign"

        conn.execute(
            """UPDATE attacker_sessions
               SET session_id = COALESCE(NULLIF(?, ''), session_id),
                   attempt_count = ?, malicious_count = ?,
                   classification = ?, last_activity = ?
               WHERE ip = ?""",
            (session_id, new_attempt, new_mal, classification, now, ip)
        )
    else:
        classification = "malicious" if is_malicious else "benign"
        conn.execute(
            """INSERT INTO attacker_sessions
               (ip, session_id, attempt_count, malicious_count, classification,
                first_seen, last_activity, is_banned, ban_expires)
               VALUES (?, ?, 1, ?, ?, ?, ?, 0, '')""",
            (ip, session_id, 1 if is_malicious else 0, classification, now, now)
        )
    conn.commit()


def get_attacker_session(ip):
    conn = _get_conn()
    row = conn.execute(
        "SELECT * FROM attacker_sessions WHERE ip = ?", (ip,)
    ).fetchone()
    return dict(row) if row else None


def get_attacker_sessions(limit=50):
    conn = _get_conn()
    rows = conn.execute(
        "SELECT * FROM attacker_sessions ORDER BY last_activity DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(r) for r in rows]


def ban_ip_in_db(ip, ban_expires):
    conn = _get_conn()
    conn.execute(
        "UPDATE attacker_sessions SET is_banned = 1, ban_expires = ? WHERE ip = ?",
        (ban_expires, ip)
    )
    conn.commit()


def unban_ip_in_db(ip):
    conn = _get_conn()
    conn.execute(
        "UPDATE attacker_sessions SET is_banned = 0, ban_expires = '' WHERE ip = ?",
        (ip,)
    )
    conn.commit()


# ── Honeypot Interactions ───────────────────────────────────

def log_honeypot_interaction(ip, session_id, endpoint, method="GET",
                             headers_json="{}", body_snippet=""):
    conn = _get_conn()
    now = datetime.utcnow().isoformat()
    seq = conn.execute(
        "SELECT COUNT(*) as cnt FROM honeypot_interactions WHERE ip = ?", (ip,)
    ).fetchone()["cnt"] + 1

    conn.execute(
        """INSERT INTO honeypot_interactions
           (ip, session_id, endpoint, method, headers_json, body_snippet,
            sequence_number, timestamp)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (ip, session_id, endpoint, method, headers_json, body_snippet, seq, now)
    )
    conn.commit()
    return seq


def get_honeypot_interactions(ip=None, limit=50):
    conn = _get_conn()
    if ip:
        rows = conn.execute(
            "SELECT * FROM honeypot_interactions WHERE ip = ? ORDER BY id DESC LIMIT ?",
            (ip, limit)
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM honeypot_interactions ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


def count_honeypot_endpoints_by_ip(ip):
    conn = _get_conn()
    row = conn.execute(
        "SELECT COUNT(DISTINCT endpoint) as cnt FROM honeypot_interactions WHERE ip = ?",
        (ip,)
    ).fetchone()
    return row["cnt"] if row else 0


# ── Statistics ──────────────────────────────────────────────

def get_stats():
    conn = _get_conn()
    total = conn.execute("SELECT COUNT(*) as c FROM request_logs").fetchone()["c"]
    blocked = conn.execute("SELECT COUNT(*) as c FROM request_logs WHERE blocked = 1").fetchone()["c"]
    alerts_count = conn.execute("SELECT COUNT(*) as c FROM alerts").fetchone()["c"]
    critical = conn.execute("SELECT COUNT(*) as c FROM alerts WHERE severity = 'CRITICAL'").fetchone()["c"]
    honeypot_hits = conn.execute("SELECT COUNT(*) as c FROM honeypot_interactions").fetchone()["c"]
    banned = conn.execute("SELECT COUNT(*) as c FROM attacker_sessions WHERE is_banned = 1").fetchone()["c"]

    return {
        "total_requests": total,
        "blocked_requests": blocked,
        "total_alerts": alerts_count,
        "critical_alerts": critical,
        "honeypot_hits": honeypot_hits,
        "banned_ips": banned,
    }


def get_top_attacked_urls(limit=10):
    conn = _get_conn()
    rows = conn.execute(
        """SELECT url, COUNT(*) as hit_count, MAX(risk_score) as max_risk
           FROM request_logs WHERE risk_score > 25
           GROUP BY url ORDER BY hit_count DESC LIMIT ?""",
        (limit,)
    ).fetchall()
    return [dict(r) for r in rows]


def get_attack_timeline(minutes=30):
    """Return attack counts bucketed by minute for the last N minutes."""
    conn = _get_conn()
    rows = conn.execute(
        """SELECT substr(timestamp, 1, 16) as minute, COUNT(*) as count
           FROM request_logs WHERE risk_score > 25
           GROUP BY minute ORDER BY minute DESC LIMIT ?""",
        (minutes,)
    ).fetchall()
    return [dict(r) for r in reversed(rows)]
