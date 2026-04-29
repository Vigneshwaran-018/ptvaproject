"""
Adaptive SSRF Guardian - Central Configuration
"""

import os

# ── Server Ports ──────────────────────────────────────────────
MAIN_APP_PORT = 5000
METADATA_SERVER_PORT = 8181

# ── Mode ──────────────────────────────────────────────────────
# "vulnerable" = no protection, "protected" = full guardian pipeline
DEFAULT_MODE = "protected"

# ── Database ──────────────────────────────────────────────────
DATABASE_PATH = os.path.join(os.path.dirname(__file__), "ssrf_guardian.db")

# ── Internal / Private IP Ranges (CIDR-like patterns) ────────
PRIVATE_IP_PREFIXES = [
    "127.", "10.", "192.168.", "0.0.0.0",
    "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.23.",
    "172.24.", "172.25.", "172.26.", "172.27.",
    "172.28.", "172.29.", "172.30.", "172.31.",
    "169.254.",
]
PRIVATE_IP_EXACT = ["::1", "0:0:0:0:0:0:0:1"]

# ── Cloud Metadata Endpoints ─────────────────────────────────
CLOUD_METADATA_HOSTS = [
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.google.com",
    "100.100.100.200",           # Alibaba
]

# ── Blocked Protocols ────────────────────────────────────────
BLOCKED_PROTOCOLS = ["file://", "ftp://", "gopher://", "dict://", "ldap://"]

# ── Risk Score Thresholds ────────────────────────────────────
RISK_THRESHOLDS = {
    "LOW":      (0, 25),
    "MEDIUM":   (26, 55),
    "HIGH":     (56, 85),
    "CRITICAL": (86, 100),
}

# ── Risk Scorer Weights ─────────────────────────────────────
RISK_WEIGHTS = {
    "rule":     0.35,
    "anomaly":  0.25,
    "honeypot": 0.25,
    "session":  0.15,
}

# ── Escalation Settings ─────────────────────────────────────
ESCALATION = {
    "watchlist_after":     2,     # suspicious after N malicious requests
    "block_after":         3,     # block after N malicious requests
    "ban_duration_seconds": 300,  # 5-minute IP ban
}

# ── Anomaly Detector ────────────────────────────────────────
ANOMALY_NEW_DOMAIN_PENALTY  = 0.4
ANOMALY_RARE_DOMAIN_PENALTY = 0.2
ANOMALY_INTERNAL_IP_PENALTY = 0.4
ANOMALY_BASELINE_DECAY_HOURS = 24

# ── Honeypot ─────────────────────────────────────────────────
HONEYPOT_ENDPOINTS = ["/fake-metadata", "/internal-api/v1/users", "/admin-config"]
HONEYPOT_MIN_DELAY_MS = 500
HONEYPOT_MAX_DELAY_MS = 2000

# ── Request Interceptor ─────────────────────────────────────
REQUEST_TIMEOUT = 5   # seconds
