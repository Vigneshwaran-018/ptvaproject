"""
Adaptive SSRF Guardian - Main Flask Application
Vulnerable web app + API endpoints + dashboard serving.
"""

import os
import uuid
from flask import (Flask, request, jsonify, render_template,
                   make_response, redirect)
import config
import database as db
from guardian.honeypot import honeypot_bp
from guardian.request_interceptor import intercept_request
from guardian.static_analyzer import scan_project
from guardian.anomaly_detector import seed_baseline
from guardian import session_tracker

app = Flask(__name__)
app.secret_key = "ssrf-guardian-secret-key-change-in-production"

# ── State ────────────────────────────────────────────────────
current_mode = config.DEFAULT_MODE   # "vulnerable" or "protected"

# ── Register Honeypot Blueprint ──────────────────────────────
app.register_blueprint(honeypot_bp)


# ── Middleware: Assign Session Cookie ────────────────────────

@app.before_request
def assign_session():
    """Assign a session cookie to every visitor for tracking."""
    if "ssrf_session" not in request.cookies:
        # Will be set in after_request
        request.needs_session = True
    else:
        request.needs_session = False


@app.after_request
def set_session_cookie(response):
    """Set session cookie if needed."""
    if getattr(request, "needs_session", False):
        session_id = str(uuid.uuid4())
        response.set_cookie("ssrf_session", session_id, max_age=3600, httponly=True)
    return response


# ── Dashboard ────────────────────────────────────────────────

@app.route("/")
def dashboard():
    """Serve the main dashboard."""
    return render_template("dashboard.html")


# ── Vulnerable Endpoint ─────────────────────────────────────

@app.route("/fetch")
def fetch_url():
    """
    The intentionally vulnerable (or protected) endpoint.
    Usage: GET /fetch?url=<target_url>
    """
    global current_mode

    target_url = request.args.get("url", "").strip()
    if not target_url:
        return jsonify({"error": "Missing 'url' parameter. Usage: /fetch?url=https://example.com"}), 400

    client_ip = request.remote_addr or "127.0.0.1"
    session_id = request.cookies.get("ssrf_session", "")

    result = intercept_request(
        url=target_url,
        client_ip=client_ip,
        session_id=session_id,
        mode=current_mode
    )

    if not result.allowed:
        return jsonify({
            "status": "blocked",
            "reason": result.response_action.details if result.response_action else "Blocked by guardian",
            "risk": result.risk_result.to_dict() if result.risk_result else {},
            "mode": current_mode,
        }), 403

    return jsonify({
        "status": "success",
        "fetched_url": target_url,
        "response_data": result.response_data,
        "status_code": result.status_code,
        "response_time_ms": round(result.response_time_ms, 2),
        "risk": result.risk_result.to_dict() if result.risk_result else {},
        "mode": current_mode,
    })


# ── API: System Status ──────────────────────────────────────

@app.route("/api/status")
def api_status():
    global current_mode
    stats = db.get_stats()
    return jsonify({
        "mode": current_mode,
        **stats,
    })


# ── API: Mode Toggle ────────────────────────────────────────

@app.route("/api/mode", methods=["POST"])
def api_mode():
    global current_mode
    data = request.get_json(force=True, silent=True) or {}
    new_mode = data.get("mode", "")

    if new_mode not in ("vulnerable", "protected"):
        return jsonify({"error": "Invalid mode. Use 'vulnerable' or 'protected'."}), 400

    current_mode = new_mode
    return jsonify({"mode": current_mode, "message": f"Mode switched to {current_mode}"})


# ── API: Logs ────────────────────────────────────────────────

@app.route("/api/logs")
def api_logs():
    limit = request.args.get("limit", 100, type=int)
    logs = db.get_logs(limit)
    return jsonify(logs)


# ── API: Alerts ──────────────────────────────────────────────

@app.route("/api/alerts")
def api_alerts():
    limit = request.args.get("limit", 100, type=int)
    alerts = db.get_alerts(limit)
    return jsonify(alerts)


# ── API: Statistics ──────────────────────────────────────────

@app.route("/api/stats")
def api_stats():
    return jsonify(db.get_stats())


# ── API: Top Attacked URLs ──────────────────────────────────

@app.route("/api/top-urls")
def api_top_urls():
    data = db.get_top_attacked_urls(10)
    return jsonify(data)


# ── API: Attack Timeline ────────────────────────────────────

@app.route("/api/timeline")
def api_timeline():
    data = db.get_attack_timeline(30)
    return jsonify(data)


# ── API: Attacker Sessions ──────────────────────────────────

@app.route("/api/sessions")
def api_sessions():
    sessions = session_tracker.get_all_sessions()
    return jsonify(sessions)


# ── API: Unban IP ────────────────────────────────────────────

@app.route("/api/unban", methods=["POST"])
def api_unban():
    data = request.get_json(force=True, silent=True) or {}
    ip = data.get("ip", "")
    if not ip:
        return jsonify({"error": "Missing 'ip' parameter"}), 400

    session_tracker.unban_ip(ip)
    return jsonify({"message": f"IP {ip} has been unbanned", "ip": ip})


# ── API: Static Code Scan ───────────────────────────────────

@app.route("/api/scan", methods=["POST"])
def api_scan():
    project_dir = os.path.dirname(os.path.abspath(__file__))
    findings = scan_project(project_dir)
    return jsonify({
        "scan_time": __import__("datetime").datetime.utcnow().isoformat(),
        "total_findings": len(findings),
        "findings": findings,
    })


# ── API: Seed Baseline ──────────────────────────────────────

@app.route("/api/baseline", methods=["POST"])
def api_baseline():
    """Seed the anomaly detector baseline with known-good domains."""
    data = request.get_json(force=True, silent=True) or {}
    domains = data.get("domains", [])

    if not domains:
        # Default seed
        domains = [
            "httpbin.org", "example.com", "jsonplaceholder.typicode.com",
            "api.github.com", "www.google.com",
        ]

    seed_baseline(domains)
    return jsonify({
        "message": f"Baseline seeded with {len(domains)} domains",
        "domains": domains,
    })


# ── Initialize & Run ────────────────────────────────────────

if __name__ == "__main__":
    db.init_db()

    # Seed baseline with common domains
    seed_baseline([
        "httpbin.org", "example.com", "jsonplaceholder.typicode.com",
        "api.github.com", "www.google.com", "www.wikipedia.org",
    ])

    print("=" * 60)
    print("  Adaptive SSRF Guardian")
    print("  Multi-Layer Detection & Prevention System")
    print("=" * 60)
    print(f"  Dashboard:  http://127.0.0.1:{config.MAIN_APP_PORT}/")
    print(f"  Mode:       {current_mode}")
    print(f"  Database:   {config.DATABASE_PATH}")
    print("=" * 60)
    print("  Make sure metadata_server.py is running on port 8181!")
    print("=" * 60)

    app.run(host="0.0.0.0", port=config.MAIN_APP_PORT, debug=True)
