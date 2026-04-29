"""
Adaptive SSRF Guardian - Advanced Honeypot / Deception Module
Registers fake internal service endpoints that log attacker behavior.
"""

import json
import time
import random
from flask import Blueprint, request, jsonify
from datetime import datetime
import config
import database as db
from guardian import session_tracker

honeypot_bp = Blueprint("honeypot", __name__)


# ── Fake Metadata Endpoint ──────────────────────────────────

@honeypot_bp.route("/fake-metadata")
@honeypot_bp.route("/fake-metadata/")
def fake_metadata():
    """Simulates an AWS-style metadata endpoint."""
    _log_and_alert(request, "/fake-metadata")

    # Artificial delay to slow down scanners
    _artificial_delay()

    return jsonify({
        "Code": "Success",
        "LastUpdated": "2026-03-28T10:00:00Z",
        "Type": "AWS-HMAC",
        "AccessKeyId": "AKIAI44QH8DHBEXAMPLE",
        "SecretAccessKey": "je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY",
        "Token": "AQoDYXdzEJr...<truncated>...zEXAMPLETOKEN",
        "Expiration": "2026-03-28T16:00:00Z",
    })


# ── Fake Internal API Endpoint ──────────────────────────────

@honeypot_bp.route("/internal-api/v1/users")
@honeypot_bp.route("/internal-api/v1/users/")
def fake_internal_api():
    """Simulates an internal user management API."""
    _log_and_alert(request, "/internal-api/v1/users")
    _artificial_delay()

    return jsonify({
        "status": "ok",
        "users": [
            {"id": 1, "username": "admin", "role": "administrator",
             "email": "admin@internal.corp"},
            {"id": 2, "username": "deploy-bot", "role": "service-account",
             "email": "deploy@internal.corp"},
            {"id": 3, "username": "db-reader", "role": "read-only",
             "email": "reader@internal.corp"},
        ],
        "total": 3,
        "api_version": "1.0.3",
    })


# ── Fake Admin Config Endpoint ──────────────────────────────

@honeypot_bp.route("/admin-config")
@honeypot_bp.route("/admin-config/")
def fake_admin_config():
    """Simulates an admin configuration endpoint."""
    _log_and_alert(request, "/admin-config")
    _artificial_delay()

    return jsonify({
        "app_name": "InternalPortal",
        "version": "4.2.1",
        "database": {
            "host": "db-master.internal.corp",
            "port": 5432,
            "name": "production_db",
            "user": "app_user",
            "password": "s3cur3_p@ssw0rd_EXAMPLE",
        },
        "redis": {
            "host": "cache.internal.corp",
            "port": 6379,
        },
        "api_keys": {
            "stripe": "sk_live_EXAMPLE_KEY_DO_NOT_USE",
            "sendgrid": "SG.EXAMPLE_KEY",
        },
        "debug_mode": True,
    })


# ── Helper Functions ────────────────────────────────────────

def _artificial_delay():
    """Introduce random delay to slow down automated scanners."""
    delay = random.uniform(
        config.HONEYPOT_MIN_DELAY_MS / 1000.0,
        config.HONEYPOT_MAX_DELAY_MS / 1000.0,
    )
    time.sleep(delay)


def _log_and_alert(req, endpoint):
    """Log honeypot interaction and trigger alerts."""
    ip = req.remote_addr or "unknown"
    session_id = req.cookies.get("ssrf_session", "")

    # Capture request headers
    headers = dict(req.headers)
    headers_json = json.dumps(headers, default=str)

    # Capture body snippet
    body = ""
    try:
        body = req.get_data(as_text=True)[:500]
    except Exception:
        pass

    # Log interaction to honeypot_interactions table
    seq = db.log_honeypot_interaction(
        ip=ip,
        session_id=session_id,
        endpoint=endpoint,
        method=req.method,
        headers_json=headers_json,
        body_snippet=body,
    )

    # Check for multi-endpoint recon
    unique_endpoints = db.count_honeypot_endpoints_by_ip(ip)
    if unique_endpoints >= 2:
        alert_type = "honeypot_recon"
        details = (
            f"Multi-endpoint reconnaissance detected! IP {ip} accessed "
            f"{unique_endpoints} different honeypot endpoints. "
            f"Latest: {endpoint} (interaction #{seq})"
        )
    else:
        alert_type = "honeypot_trigger"
        details = (
            f"Honeypot endpoint accessed: {endpoint} by IP {ip}. "
            f"Method: {req.method}, Interaction #{seq}"
        )

    # Log CRITICAL alert
    db.log_alert(
        alert_type=alert_type,
        severity="CRITICAL",
        risk_score=100,
        source_ip=ip,
        details=details,
    )

    # Immediately escalate session
    session_tracker.track_request(ip, session_id, risk_score=100)

    # Auto-ban after honeypot access
    if not session_tracker.is_banned(ip):
        session_tracker.ban_ip(ip)
