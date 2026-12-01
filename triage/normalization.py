"""Alert normalization: converts varied raw formats into a standard schema."""

from typing import Any

SEVERITY_MAP = {"low": "Low", "medium": "Medium", "high": "High", "critical": "Critical"}


def normalize_alert(raw: dict[str, Any]) -> dict[str, Any]:
    """
    Accepts loosely-structured alert dicts (e.g. from different SIEMs)
    and returns a canonicalized record.
    """
    severity_raw = str(raw.get("severity") or raw.get("sev") or "Low").lower()
    severity = SEVERITY_MAP.get(severity_raw, "Low")

    return {
        "alert_id": raw.get("alert_id") or raw.get("id") or "UNKNOWN",
        "timestamp": raw.get("timestamp") or raw.get("ts") or "",
        "source_ip": raw.get("source_ip") or raw.get("src") or raw.get("src_ip") or "",
        "destination_ip": raw.get("destination_ip") or raw.get("dst") or raw.get("dst_ip") or "",
        "protocol": str(raw.get("protocol") or raw.get("proto") or "UNKNOWN").upper(),
        "port": _safe_int(raw.get("port") or raw.get("dst_port"), default=0),
        "severity": severity,
        "alert_type": raw.get("alert_type") or raw.get("type") or "Unknown",
        "alert_frequency": _safe_int(raw.get("alert_frequency") or raw.get("freq"), default=1),
        "source_reputation": _safe_float(raw.get("source_reputation") or raw.get("rep"), default=0.0),
        "description": raw.get("description") or "",
    }


def _safe_int(val, default: int = 0) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _safe_float(val, default: float = 0.0) -> float:
    try:
        return float(val)
    except (TypeError, ValueError):
        return default
