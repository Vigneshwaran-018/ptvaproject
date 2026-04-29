"""
Adaptive SSRF Guardian - Composite Risk Scoring Engine
Fuses signals from all detection modules into a single 0-100 score.
"""

import config
from guardian.session_tracker import get_session_score


class RiskResult:
    """Composite risk assessment result."""

    def __init__(self, score=0, level="LOW", factors=None):
        self.score = min(100, max(0, score))
        self.level = level
        self.factors = factors or {}

    def to_dict(self):
        return {
            "score": self.score,
            "level": self.level,
            "factors": self.factors,
        }


def _score_to_level(score):
    """Map numeric score to severity level."""
    for level, (low, high) in config.RISK_THRESHOLDS.items():
        if low <= score <= high:
            return level
    return "CRITICAL" if score > 85 else "LOW"


def compute_risk(url, ip, session_id, rule_result, anomaly_result, is_honeypot=False):
    """
    Compute a composite risk score from all detection modules.

    Score = w1 * rule_score + w2 * anomaly_score + w3 * honeypot_score + w4 * session_score

    Args:
        url: The request URL
        ip: Source IP address
        session_id: Session identifier
        rule_result: RuleResult from rule_engine
        anomaly_result: AnomalyResult from anomaly_detector
        is_honeypot: Whether this is a honeypot access

    Returns:
        RiskResult with composite score, level, and factor breakdown
    """
    weights = config.RISK_WEIGHTS

    # ── Individual scores ────────────────────────────────────
    rule_score = rule_result.score if rule_result else 0
    anomaly_score = anomaly_result.score if anomaly_result else 0
    honeypot_score = 100 if is_honeypot else 0
    session_score = get_session_score(ip)

    # ── Weighted composite ───────────────────────────────────
    composite = (
        weights["rule"] * rule_score
        + weights["anomaly"] * anomaly_score
        + weights["honeypot"] * honeypot_score
        + weights["session"] * session_score
    )

    # Honeypot access always escalates to at least CRITICAL threshold
    if is_honeypot:
        composite = max(composite, config.RISK_THRESHOLDS["CRITICAL"][0])

    final_score = int(min(100, max(0, composite)))
    level = _score_to_level(final_score)

    factors = {
        "rule": {"score": rule_score, "weight": weights["rule"],
                 "weighted": round(weights["rule"] * rule_score, 1)},
        "anomaly": {"score": anomaly_score, "weight": weights["anomaly"],
                    "weighted": round(weights["anomaly"] * anomaly_score, 1)},
        "honeypot": {"score": honeypot_score, "weight": weights["honeypot"],
                     "weighted": round(weights["honeypot"] * honeypot_score, 1)},
        "session": {"score": session_score, "weight": weights["session"],
                    "weighted": round(weights["session"] * session_score, 1)},
    }

    return RiskResult(score=final_score, level=level, factors=factors)
