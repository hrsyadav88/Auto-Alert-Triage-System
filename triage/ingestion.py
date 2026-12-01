"""
Alert ingestion pipeline: normalize → enrich → score → prioritize → recommend.
"""

from triage.normalization import normalize_alert
from triage.enrichment import enrich_alert
from triage.scoring import score_alert
from triage.prioritization import prioritize_alert
from triage.recommendations import get_recommendation


def ingest_alert(raw: dict, ml_probability: float = 0.5) -> dict:
    """
    Full triage pipeline for a single raw alert.
    ml_probability: P(True Positive) from the ML classifier (0.0–1.0).
    """
    alert = normalize_alert(raw)
    alert = enrich_alert(alert)
    alert = score_alert(alert, ml_probability)
    alert = prioritize_alert(alert)
    alert = get_recommendation(alert)
    return alert
