"""
Loads the trained model and exposes a predict() function.
"""

import os
import joblib
import numpy as np
import pandas as pd

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, "models", "alert_classifier.pkl")

SEVERITY_MAP = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
PROTOCOL_COLS = ["TCP", "UDP", "ICMP", "HTTP", "HTTPS", "DNS", "SMB", "UNKNOWN"]

_artifact = None


def _load():
    global _artifact
    if _artifact is None:
        if not os.path.exists(MODEL_PATH):
            raise FileNotFoundError(
                f"Model not found at {MODEL_PATH}. Run: python models/train_model.py"
            )
        _artifact = joblib.load(MODEL_PATH)
    return _artifact


def predict_proba(alert: dict) -> float:
    """
    Returns P(True Positive) for a normalized alert dict.
    Falls back to 0.5 if model is unavailable.
    """
    try:
        artifact = _load()
        model = artifact["model"]
        feature_cols = artifact["feature_cols"]
    except FileNotFoundError:
        return 0.5

    row: dict = {}
    row["severity_num"] = SEVERITY_MAP.get(alert.get("severity", "Low"), 1)
    row["alert_frequency"] = alert.get("alert_frequency", 1)
    row["source_reputation"] = alert.get("source_reputation", 0.0)
    port = alert.get("port", 0)
    row["port_well_known"] = int(port < 1024)
    row["port_registered"] = int(1024 <= port < 49152)

    proto = str(alert.get("protocol", "UNKNOWN")).upper()
    for p in PROTOCOL_COLS:
        row[f"proto_{p}"] = int(proto == p)

    df = pd.DataFrame([row])[feature_cols].fillna(0)
    return float(model.predict_proba(df)[0][1])
