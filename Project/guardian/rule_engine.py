"""
Adaptive SSRF Guardian - Rule-Based Detection Engine
Checks URLs against known SSRF patterns and returns numeric risk scores.
"""

import socket
import ipaddress
from urllib.parse import urlparse
import config


class RuleResult:
    """Result of rule-based URL analysis."""

    def __init__(self, score=0, triggered_rules=None, details=""):
        self.score = min(100, max(0, score))
        self.triggered_rules = triggered_rules or []
        self.details = details

    def to_dict(self):
        return {
            "score": self.score,
            "triggered_rules": self.triggered_rules,
            "details": self.details,
        }


def _is_private_ip(ip_str):
    """Check if an IP address is in a private/reserved range."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_reserved
            or addr.is_link_local
        )
    except ValueError:
        return False


def _resolve_hostname(hostname):
    """Resolve hostname to IP address. Returns None on failure."""
    try:
        return socket.gethostbyname(hostname)
    except (socket.gaierror, socket.herror):
        return None


def check_url(url):
    """
    Analyze a URL for SSRF indicators.
    Returns a RuleResult with a numeric score (0-100) and triggered rules.
    """
    score = 0
    triggered = []
    details_parts = []

    if not url or not isinstance(url, str):
        return RuleResult(0, [], "Empty or invalid URL")

    url_lower = url.strip().lower()

    # ── 1. Blocked protocol check ────────────────────────────
    for proto in config.BLOCKED_PROTOCOLS:
        if url_lower.startswith(proto):
            triggered.append(f"blocked_protocol:{proto}")
            details_parts.append(f"Blocked protocol detected: {proto}")
            score = max(score, 90)

    # ── 2. Parse URL ─────────────────────────────────────────
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        port = parsed.port
    except Exception:
        return RuleResult(0, [], "URL parse error (non-HTTP)")

    if not hostname:
        return RuleResult(score, triggered, "; ".join(details_parts) or "No hostname")

    # ── 3. Cloud metadata endpoint check ─────────────────────
    for meta_host in config.CLOUD_METADATA_HOSTS:
        if hostname == meta_host or hostname.endswith("." + meta_host):
            triggered.append(f"cloud_metadata:{meta_host}")
            details_parts.append(f"Cloud metadata endpoint detected: {meta_host}")
            score = max(score, 95)

    # ── 4. Direct private IP check ───────────────────────────
    if _is_private_ip(hostname):
        triggered.append(f"private_ip:{hostname}")
        details_parts.append(f"Direct private/reserved IP: {hostname}")
        score = max(score, 80)

    # ── 5. Exact match private IPs (IPv6 shorthand etc.) ─────
    if hostname in config.PRIVATE_IP_EXACT:
        triggered.append(f"private_ip_exact:{hostname}")
        details_parts.append(f"Exact private IP match: {hostname}")
        score = max(score, 80)

    # ── 6. Prefix-based private IP check ─────────────────────
    for prefix in config.PRIVATE_IP_PREFIXES:
        if hostname.startswith(prefix):
            triggered.append(f"private_prefix:{prefix}")
            details_parts.append(f"Private IP prefix match: {prefix}")
            score = max(score, 80)
            break

    # ── 7. DNS rebinding check ───────────────────────────────
    if score < 80 and not _is_private_ip(hostname):
        resolved = _resolve_hostname(hostname)
        if resolved and _is_private_ip(resolved):
            triggered.append(f"dns_rebinding:{hostname}->{resolved}")
            details_parts.append(
                f"DNS rebinding: {hostname} resolves to private IP {resolved}"
            )
            score = max(score, 85)

    # ── 8. Suspicious port check ─────────────────────────────
    suspicious_ports = {22, 25, 3306, 5432, 6379, 27017, 11211, 8181}
    if port and port in suspicious_ports:
        triggered.append(f"suspicious_port:{port}")
        details_parts.append(f"Suspicious port: {port}")
        score = max(score, 60)

    # ── 9. URL encoding / obfuscation techniques ────────────
    obfuscation_patterns = [
        "%00", "%0d%0a", "@", "#@",            # null bytes, CRLF, credential bypass
        "0x7f000001", "2130706433",             # hex/decimal 127.0.0.1
        "0177.0.0.1", "0x7f.0.0.1",            # octal/hex octets
    ]
    for pattern in obfuscation_patterns:
        if pattern in url_lower:
            triggered.append(f"obfuscation:{pattern}")
            details_parts.append(f"URL obfuscation technique: {pattern}")
            score = max(score, 70)
            break

    details = "; ".join(details_parts) if details_parts else "No rules triggered"
    return RuleResult(score, triggered, details)
