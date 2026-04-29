"""
Adaptive SSRF Guardian - Runtime Request Interceptor
Orchestrates the full detection pipeline for every outgoing request.
"""

import time
import socket
from urllib.parse import urlparse
import requests as http_lib
import config
import database as db
from guardian import rule_engine, anomaly_detector, risk_scorer
from guardian import session_tracker, response_system


class InterceptResult:
    """Result of intercepting and analyzing a request."""

    def __init__(self, allowed=True, risk_result=None, response_action=None,
                 response_data=None, status_code=0, response_time_ms=0):
        self.allowed = allowed
        self.risk_result = risk_result
        self.response_action = response_action
        self.response_data = response_data
        self.status_code = status_code
        self.response_time_ms = response_time_ms

    def to_dict(self):
        return {
            "allowed": self.allowed,
            "risk": self.risk_result.to_dict() if self.risk_result else {},
            "action": self.response_action.to_dict() if self.response_action else {},
            "status_code": self.status_code,
            "response_time_ms": round(self.response_time_ms, 2),
        }


def _resolve_ip(hostname):
    """Resolve hostname to IP."""
    try:
        return socket.gethostbyname(hostname)
    except Exception:
        return ""


def intercept_request(url, client_ip="127.0.0.1", session_id="", mode="protected"):
    """
    Full detection pipeline for an outgoing request.

    Pipeline (protected mode):
      1. Check if IP is banned → reject immediately
      2. Run rule_engine.check_url() → RuleResult
      3. Run anomaly_detector.analyze() → AnomalyResult
      4. Run risk_scorer.compute_risk() → RiskResult
      5. Run session_tracker.track_request() → update session state
      6. Run response_system.handle_threat() → ResponseAction
      7. If allowed: execute request, log result, update baseline
      8. If blocked: return block response, log alert

    In vulnerable mode: skip all checks, execute directly.
    """

    # ── Vulnerable mode: no protection ──────────────────────
    if mode == "vulnerable":
        return _execute_raw(url, client_ip)

    # ── Step 1: Check IP ban ────────────────────────────────
    if session_tracker.is_banned(client_ip):
        risk_r = risk_scorer.RiskResult(score=100, level="CRITICAL",
                                        factors={"ban": "IP is banned"})
        action = response_system.ResponseAction(
            action="banned", blocked=True,
            details=f"IP {client_ip} is currently banned"
        )
        db.log_request(
            url=url, ip=client_ip, risk_score=100, risk_level="CRITICAL",
            blocked=True, details="Request from banned IP"
        )
        return InterceptResult(
            allowed=False, risk_result=risk_r, response_action=action
        )

    # ── Step 2: Rule-based check ────────────────────────────
    rule_result = rule_engine.check_url(url)

    # ── Step 3: Anomaly detection ───────────────────────────
    anomaly_result = anomaly_detector.analyze(url)

    # ── Step 4: Composite risk scoring ──────────────────────
    risk_result = risk_scorer.compute_risk(
        url=url, ip=client_ip, session_id=session_id,
        rule_result=rule_result, anomaly_result=anomaly_result,
        is_honeypot=False
    )

    # ── Step 5: Update session tracking ─────────────────────
    session_tracker.track_request(client_ip, session_id, risk_result.score)

    # ── Step 6: Determine response action ───────────────────
    resp_action = response_system.handle_threat(risk_result, client_ip, session_id)

    # ── Resolve IP for logging ──────────────────────────────
    try:
        parsed = urlparse(url)
        resolved_ip = _resolve_ip(parsed.hostname or "")
    except Exception:
        resolved_ip = ""

    # ── Step 7/8: Execute or block ──────────────────────────
    if resp_action.blocked:
        db.log_request(
            url=url, ip=client_ip, resolved_ip=resolved_ip,
            risk_score=risk_result.score, risk_level=risk_result.level,
            blocked=True, details=resp_action.details
        )
        return InterceptResult(
            allowed=False, risk_result=risk_result,
            response_action=resp_action
        )

    # Execute the actual request
    start = time.time()
    try:
        resp = http_lib.get(url, timeout=config.REQUEST_TIMEOUT, allow_redirects=False)
        elapsed = (time.time() - start) * 1000
        response_data = resp.text[:5000]
        status_code = resp.status_code
    except http_lib.exceptions.RequestException as e:
        elapsed = (time.time() - start) * 1000
        response_data = f"Request failed: {str(e)}"
        status_code = 0

    # Log the request
    db.log_request(
        url=url, ip=client_ip, resolved_ip=resolved_ip,
        status_code=status_code, response_time_ms=elapsed,
        risk_score=risk_result.score, risk_level=risk_result.level,
        blocked=False, details=resp_action.details
    )

    # Update anomaly baseline for benign requests
    if risk_result.score < 25:
        anomaly_detector.update_baseline(url)

    return InterceptResult(
        allowed=True, risk_result=risk_result,
        response_action=resp_action, response_data=response_data,
        status_code=status_code, response_time_ms=elapsed
    )


def _execute_raw(url, client_ip):
    """Execute request without any protection (vulnerable mode)."""
    start = time.time()
    try:
        resp = http_lib.get(url, timeout=config.REQUEST_TIMEOUT, allow_redirects=False)
        elapsed = (time.time() - start) * 1000
        response_data = resp.text[:5000]
        status_code = resp.status_code
    except http_lib.exceptions.RequestException as e:
        elapsed = (time.time() - start) * 1000
        response_data = f"Request failed: {str(e)}"
        status_code = 0

    db.log_request(
        url=url, ip=client_ip, status_code=status_code,
        response_time_ms=elapsed, risk_score=0, risk_level="NONE",
        blocked=False, details="Vulnerable mode — no protection"
    )

    return InterceptResult(
        allowed=True,
        risk_result=risk_scorer.RiskResult(0, "NONE", {}),
        response_action=response_system.ResponseAction("none", False, "Vulnerable mode"),
        response_data=response_data,
        status_code=status_code,
        response_time_ms=elapsed
    )
