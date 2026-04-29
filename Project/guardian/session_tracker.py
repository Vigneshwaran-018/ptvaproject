"""
Adaptive SSRF Guardian - Session-Based Attacker Tracking
Tracks attacker behavior across requests using IP + session ID.
"""

from datetime import datetime, timedelta
import threading
import config
import database as db


class SessionInfo:
    """Information about a tracked session."""

    def __init__(self, ip, session_id="", attempt_count=0, malicious_count=0,
                 classification="benign", is_banned=False, ban_expires=None):
        self.ip = ip
        self.session_id = session_id
        self.attempt_count = attempt_count
        self.malicious_count = malicious_count
        self.classification = classification
        self.is_banned = is_banned
        self.ban_expires = ban_expires

    def to_dict(self):
        return {
            "ip": self.ip,
            "session_id": self.session_id,
            "attempt_count": self.attempt_count,
            "malicious_count": self.malicious_count,
            "classification": self.classification,
            "is_banned": self.is_banned,
            "ban_expires": self.ban_expires.isoformat() if self.ban_expires else "",
        }


# In-memory caches for fast lookup
_lock = threading.Lock()
_banned_ips = {}      # ip -> datetime (expiry)
_session_cache = {}   # ip -> SessionInfo


def track_request(ip, session_id="", risk_score=0):
    """
    Track a request from an IP. Updates attempt counts and classification.
    Returns the updated SessionInfo.
    """
    is_malicious = risk_score > config.RISK_THRESHOLDS["MEDIUM"][1]  # > 55

    # Update database
    db.upsert_attacker_session(ip, session_id, is_malicious)

    # Refresh cache from DB
    row = db.get_attacker_session(ip)
    if row:
        info = SessionInfo(
            ip=row["ip"],
            session_id=row["session_id"],
            attempt_count=row["attempt_count"],
            malicious_count=row["malicious_count"],
            classification=row["classification"],
            is_banned=bool(row["is_banned"]),
            ban_expires=_parse_datetime(row["ban_expires"]),
        )
        with _lock:
            _session_cache[ip] = info
        return info

    return SessionInfo(ip=ip, session_id=session_id)


def get_session_info(ip):
    """Get session info for an IP. Checks cache first, then DB."""
    with _lock:
        if ip in _session_cache:
            return _session_cache[ip]

    row = db.get_attacker_session(ip)
    if row:
        info = SessionInfo(
            ip=row["ip"],
            session_id=row["session_id"],
            attempt_count=row["attempt_count"],
            malicious_count=row["malicious_count"],
            classification=row["classification"],
            is_banned=bool(row["is_banned"]),
            ban_expires=_parse_datetime(row["ban_expires"]),
        )
        with _lock:
            _session_cache[ip] = info
        return info

    return None


def get_session_score(ip):
    """
    Compute a session-based risk score for the risk scorer.
    Score = min(100, malicious_count * 25)
    """
    info = get_session_info(ip)
    if info:
        return min(100, info.malicious_count * 25)
    return 0


def is_banned(ip):
    """Check if an IP is currently banned."""
    with _lock:
        if ip in _banned_ips:
            if datetime.utcnow() < _banned_ips[ip]:
                return True
            else:
                # Ban expired, clean up
                del _banned_ips[ip]
                db.unban_ip_in_db(ip)
                if ip in _session_cache:
                    _session_cache[ip].is_banned = False
                return False

    # Also check DB
    row = db.get_attacker_session(ip)
    if row and row["is_banned"]:
        ban_exp = _parse_datetime(row["ban_expires"])
        if ban_exp and datetime.utcnow() < ban_exp:
            with _lock:
                _banned_ips[ip] = ban_exp
            return True
        else:
            db.unban_ip_in_db(ip)
    return False


def ban_ip(ip, duration_seconds=None):
    """Ban an IP for a specified duration."""
    if duration_seconds is None:
        duration_seconds = config.ESCALATION["ban_duration_seconds"]

    expires = datetime.utcnow() + timedelta(seconds=duration_seconds)
    with _lock:
        _banned_ips[ip] = expires
        if ip in _session_cache:
            _session_cache[ip].is_banned = True
            _session_cache[ip].ban_expires = expires

    db.ban_ip_in_db(ip, expires.isoformat())


def unban_ip(ip):
    """Manually unban an IP."""
    with _lock:
        _banned_ips.pop(ip, None)
        if ip in _session_cache:
            _session_cache[ip].is_banned = False
            _session_cache[ip].ban_expires = None

    db.unban_ip_in_db(ip)


def get_all_sessions():
    """Return all tracked sessions."""
    return db.get_attacker_sessions()


def _parse_datetime(dt_str):
    """Parse an ISO datetime string, return None on failure."""
    if not dt_str:
        return None
    try:
        return datetime.fromisoformat(dt_str)
    except (ValueError, TypeError):
        return None
