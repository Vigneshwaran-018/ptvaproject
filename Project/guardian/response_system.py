"""
Adaptive SSRF Guardian - Automated Response System
Escalation-based response with IP banning, credential rotation simulation.
"""

import hashlib
import secrets
from datetime import datetime
import config
import database as db
from guardian import session_tracker


class ResponseAction:
    """Result of threat response evaluation."""

    def __init__(self, action="log", blocked=False, details=""):
        self.action = action
        self.blocked = blocked
        self.details = details

    def to_dict(self):
        return {
            "action": self.action,
            "blocked": self.blocked,
            "details": self.details,
        }


def handle_threat(risk_result, ip, session_id=""):
    """
    Decide on response action based on risk score and session state.

    Escalation Matrix:
    ┌────────────┬──────────────┬──────────────────────────────────────────┐
    │ Risk Score │ Session      │ Action                                   │
    ├────────────┼──────────────┼──────────────────────────────────────────┤
    │  0 - 25    │ any          │ Log only                                 │
    │ 26 - 55    │ benign       │ Log + add to watchlist                   │
    │ 26 - 55    │ suspicious+  │ Log + block request                      │
    │ 56 - 85    │ any          │ Block + flag session as malicious         │
    │ 86 - 100   │ any          │ Block + IP ban + credential rotation sim │
    └────────────┴──────────────┴──────────────────────────────────────────┘
    """
    score = risk_result.score
    level = risk_result.level

    # Get current session state
    session_info = session_tracker.get_session_info(ip)
    session_class = session_info.classification if session_info else "benign"

    # ── LOW: 0-25 ────────────────────────────────────────────
    if score <= 25:
        return ResponseAction(
            action="log",
            blocked=False,
            details=f"Request logged. Risk score: {score} ({level})",
        )

    # ── MEDIUM: 26-55 ────────────────────────────────────────
    if score <= 55:
        if session_class in ("suspicious", "malicious"):
            db.log_alert(
                alert_type="ssrf_attempt",
                severity="MEDIUM",
                risk_score=score,
                source_ip=ip,
                details=f"Medium-risk request blocked (session={session_class}). Score: {score}",
            )
            return ResponseAction(
                action="block",
                blocked=True,
                details=f"Blocked: medium risk + {session_class} session. Score: {score}",
            )
        else:
            db.log_alert(
                alert_type="ssrf_watchlist",
                severity="LOW",
                risk_score=score,
                source_ip=ip,
                details=f"IP added to watchlist. Score: {score}",
            )
            return ResponseAction(
                action="watchlist",
                blocked=False,
                details=f"Added to watchlist. Risk score: {score} ({level})",
            )

    # ── HIGH: 56-85 ──────────────────────────────────────────
    if score <= 85:
        db.log_alert(
            alert_type="ssrf_attack",
            severity="HIGH",
            risk_score=score,
            source_ip=ip,
            details=f"High-risk SSRF attempt blocked. Score: {score}. Factors: {risk_result.factors}",
        )
        return ResponseAction(
            action="block_and_flag",
            blocked=True,
            details=f"Blocked + session flagged as malicious. Score: {score} ({level})",
        )

    # ── CRITICAL: 86-100 ─────────────────────────────────────
    db.log_alert(
        alert_type="ssrf_critical",
        severity="CRITICAL",
        risk_score=score,
        source_ip=ip,
        details=f"Critical SSRF attack! Score: {score}. IP banned. Credential rotation triggered. Factors: {risk_result.factors}",
    )

    # Ban the IP
    if not session_tracker.is_banned(ip):
        session_tracker.ban_ip(ip)

    # Simulate credential rotation
    simulate_credential_rotation(ip, score)

    return ResponseAction(
        action="ban_and_rotate",
        blocked=True,
        details=f"Blocked + IP banned + credentials rotated. Score: {score} ({level})",
    )


def simulate_credential_rotation(source_ip="", risk_score=0):
    """
    Simulate cloud credential rotation as an automated response
    to a critical SSRF attack.
    """
    old_key = "AKIA" + secrets.token_hex(8).upper()
    new_key = "AKIA" + secrets.token_hex(8).upper()
    old_hash = hashlib.sha256(old_key.encode()).hexdigest()[:16]
    new_hash = hashlib.sha256(new_key.encode()).hexdigest()[:16]

    details = (
        f"Automated credential rotation triggered. "
        f"Old key hash: {old_hash}, New key hash: {new_hash}. "
        f"Triggered by IP: {source_ip}, Risk score: {risk_score}"
    )

    db.log_alert(
        alert_type="credential_rotation",
        severity="HIGH",
        risk_score=risk_score,
        source_ip=source_ip,
        details=details,
    )

    return {"old_key_hash": old_hash, "new_key_hash": new_hash}


def is_request_allowed(ip):
    """
    Check if a request from this IP should be allowed.
    Returns False if IP is banned.
    """
    return not session_tracker.is_banned(ip)
