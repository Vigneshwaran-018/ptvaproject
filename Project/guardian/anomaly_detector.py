"""
Adaptive SSRF Guardian - Behavioral Anomaly Detection
Three-factor scoring with adaptive baseline learning.
"""

import socket
import ipaddress
from urllib.parse import urlparse
from datetime import datetime
import database as db
import config


class AnomalyResult:
    """Result of anomaly analysis."""

    def __init__(self, score=0, factors=None, is_new_domain=False):
        self.score = min(100, max(0, score))
        self.factors = factors or {}
        self.is_new_domain = is_new_domain

    def to_dict(self):
        return {
            "score": self.score,
            "factors": self.factors,
            "is_new_domain": self.is_new_domain,
        }


def _extract_domain(url):
    """Extract domain from URL."""
    try:
        parsed = urlparse(url)
        return parsed.hostname or ""
    except Exception:
        return ""


def _is_internal_ip(hostname):
    """Check if hostname resolves to an internal IP."""
    try:
        ip = socket.gethostbyname(hostname)
        return ipaddress.ip_address(ip).is_private
    except Exception:
        return False


def _get_baseline_map():
    """Load baseline domains into a dict: domain -> frequency."""
    rows = db.get_baseline_domains()
    return {r["domain"]: r["frequency"] for r in rows}


def analyze(url):
    """
    Analyze a URL for behavioral anomalies using three factors:
    1. New domain penalty (never-seen or rarely-seen domains)
    2. Internal IP penalty (resolves to private IP)
    3. Frequency deviation (rare domains vs. common ones)

    Returns AnomalyResult with score 0-100.
    """
    domain = _extract_domain(url)
    if not domain:
        return AnomalyResult(0, {"error": "no domain"}, False)

    baseline = _get_baseline_map()
    factors = {}
    penalties = []

    # ── Factor 1: New Domain Penalty ─────────────────────────
    is_new = domain not in baseline
    domain_freq = baseline.get(domain, 0)

    if is_new:
        new_penalty = config.ANOMALY_NEW_DOMAIN_PENALTY
        factors["new_domain"] = {
            "penalty": new_penalty,
            "reason": "Domain never seen in baseline",
        }
    elif domain_freq < 3:
        new_penalty = config.ANOMALY_RARE_DOMAIN_PENALTY
        factors["new_domain"] = {
            "penalty": new_penalty,
            "reason": f"Rarely seen domain (freq={domain_freq})",
        }
    else:
        new_penalty = 0.0
        factors["new_domain"] = {"penalty": 0, "reason": "Known domain"}
    penalties.append(new_penalty)

    # ── Factor 2: Internal IP Penalty ────────────────────────
    try:
        is_internal = _is_internal_ip(domain)
    except Exception:
        is_internal = False

    if is_internal:
        ip_penalty = config.ANOMALY_INTERNAL_IP_PENALTY
        factors["internal_ip"] = {
            "penalty": ip_penalty,
            "reason": "Resolves to internal/private IP",
        }
    else:
        ip_penalty = 0.0
        factors["internal_ip"] = {"penalty": 0, "reason": "External IP"}
    penalties.append(ip_penalty)

    # ── Factor 3: Frequency Deviation ────────────────────────
    if baseline:
        max_freq = max(baseline.values())
        if max_freq > 0 and domain_freq < max_freq:
            freq_deviation = 1.0 - (domain_freq / max_freq)
        else:
            freq_deviation = 0.0 if domain_freq > 0 else 0.5
    else:
        freq_deviation = 0.3  # no baseline yet, mild penalty

    factors["frequency_deviation"] = {
        "penalty": round(freq_deviation, 3),
        "reason": f"freq={domain_freq}, deviation={freq_deviation:.3f}",
    }
    penalties.append(freq_deviation * 0.5)  # weight freq lower than binary factors

    # ── Combine into 0-100 score ─────────────────────────────
    raw = sum(penalties)
    score = int(min(100, raw * 100))

    return AnomalyResult(score=score, factors=factors, is_new_domain=is_new)


def update_baseline(url):
    """
    Add/update domain in baseline after a request is confirmed benign.
    Also trigger baseline decay for stale entries.
    """
    domain = _extract_domain(url)
    if domain:
        db.upsert_baseline_domain(domain)
        db.decay_baseline()


def seed_baseline(domains):
    """Seed baseline with a list of known-good domains."""
    for domain in domains:
        db.upsert_baseline_domain(domain)
