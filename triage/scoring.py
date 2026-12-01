"""
Risk Scoring Engine.

Formula:
  Risk Score = (Severity × 0.4 + ThreatIntel × 0.3 + Frequency × 0.2 + ML_Prob × 0.1) × 100
"""

SEVERITY_WEIGHTS = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
MAX_SEVERITY = 4
MAX_FREQUENCY = 50  # normalisation cap


def compute_risk_score(
    severity: str,
    threat_intel_score: float,
    alert_frequency: int,
    ml_probability: float,
) -> float:
    """Return a risk score in [0, 100]."""
    sev_norm = SEVERITY_WEIGHTS.get(severity, 1) / MAX_SEVERITY
    freq_norm = min(alert_frequency / MAX_FREQUENCY, 1.0)

    score = (
        sev_norm * 0.4
        + threat_intel_score * 0.3
        + freq_norm * 0.2
        + ml_probability * 0.1
    ) * 100

    return round(min(score, 100.0), 2)


def classify_risk(score: float) -> str:
    if score >= 81:
        return "Critical"
    if score >= 61:
        return "High"
    if score >= 31:
        return "Medium"
    return "Low"


def score_alert(alert: dict, ml_probability: float) -> dict:
    """Attach risk_score and risk_level to an enriched alert dict."""
    score = compute_risk_score(
        severity=alert.get("severity", "Low"),
        threat_intel_score=alert.get("threat_intel_score", 0.0),
        alert_frequency=alert.get("alert_frequency", 1),
        ml_probability=ml_probability,
    )
    alert["risk_score"] = score
    alert["risk_level"] = classify_risk(score)
    return alert
