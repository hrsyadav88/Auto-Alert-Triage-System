"""Maps risk scores to analyst priority tiers (P1–P4)."""


def assign_priority(risk_score: float) -> str:
    if risk_score > 80:
        return "P1"
    if risk_score > 60:
        return "P2"
    if risk_score > 40:
        return "P3"
    return "P4"


def prioritize_alert(alert: dict) -> dict:
    alert["priority"] = assign_priority(alert.get("risk_score", 0.0))
    return alert
