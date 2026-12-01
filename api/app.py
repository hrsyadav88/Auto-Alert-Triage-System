"""
FastAPI backend for Auto Alert Triage System.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from models.predictor import predict_proba
from triage.ingestion import ingest_alert

app = FastAPI(
    title="Auto Alert Triage System",
    description="AI-powered SOC alert triage, scoring and prioritization.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory store (replace with MongoDB/PostgreSQL for production)
_alert_store: dict[str, dict] = {}


# ── Schemas ──────────────────────────────────────────────────────────────────

class RawAlertIn(BaseModel):
    source_ip: str = Field(..., example="192.168.1.100")
    destination_ip: str = Field("", example="10.0.0.5")
    protocol: str = Field("TCP", example="TCP")
    port: int = Field(0, example=445)
    severity: str = Field("Medium", example="High")
    alert_type: str = Field("Unknown", example="Brute Force")
    alert_frequency: int = Field(1, example=10)
    source_reputation: float = Field(0.0, ge=0.0, le=1.0, example=0.8)
    description: str = Field("", example="Suspicious activity detected")
    timestamp: Optional[str] = None


# ── Endpoints ─────────────────────────────────────────────────────────────────

@app.get("/", tags=["Health"])
def health():
    return {"status": "ok", "service": "Auto Alert Triage System"}


@app.post("/alert", tags=["Triage"], summary="Submit a new alert for triage")
def process_alert(raw: RawAlertIn):
    alert_id = f"ALT-{uuid.uuid4().hex[:8].upper()}"
    raw_dict = raw.model_dump()
    raw_dict["alert_id"] = alert_id
    raw_dict["timestamp"] = raw_dict.get("timestamp") or datetime.utcnow().isoformat()

    ml_prob = predict_proba(raw_dict)
    triaged = ingest_alert(raw_dict, ml_probability=ml_prob)
    triaged["ml_probability"] = round(ml_prob, 4)
    triaged["created_at"] = datetime.utcnow().isoformat()

    _alert_store[alert_id] = triaged
    return triaged


@app.get("/alerts", tags=["Alerts"], summary="List all alerts")
def list_alerts(
    priority: Optional[str] = Query(None, example="P1"),
    risk_level: Optional[str] = Query(None, example="Critical"),
    limit: int = Query(100, le=500),
):
    alerts = list(_alert_store.values())
    if priority:
        alerts = [a for a in alerts if a.get("priority") == priority.upper()]
    if risk_level:
        alerts = [a for a in alerts if a.get("risk_level", "").lower() == risk_level.lower()]
    alerts.sort(key=lambda a: a.get("risk_score", 0), reverse=True)
    return {"total": len(alerts), "alerts": alerts[:limit]}


@app.get("/alerts/high", tags=["Alerts"], summary="List P1 and P2 alerts only")
def high_priority_alerts():
    alerts = [a for a in _alert_store.values() if a.get("priority") in ("P1", "P2")]
    alerts.sort(key=lambda a: a.get("risk_score", 0), reverse=True)
    return {"total": len(alerts), "alerts": alerts}


@app.get("/alerts/{alert_id}", tags=["Alerts"], summary="Get alert by ID")
def get_alert(alert_id: str):
    alert = _alert_store.get(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    return alert


@app.get("/risk-score/{alert_id}", tags=["Scoring"], summary="Get risk score for an alert")
def get_risk_score(alert_id: str):
    alert = _alert_store.get(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    return {
        "alert_id": alert_id,
        "risk_score": alert.get("risk_score"),
        "risk_level": alert.get("risk_level"),
        "priority": alert.get("priority"),
    }


@app.get("/recommendations/{alert_id}", tags=["Recommendations"], summary="Get response recommendations")
def get_recommendations(alert_id: str):
    alert = _alert_store.get(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    return {
        "alert_id": alert_id,
        "alert_type": alert.get("alert_type"),
        "recommendation": alert.get("recommendation"),
        "mitre_technique": alert.get("mitre_technique"),
        "priority": alert.get("priority"),
        "risk_score": alert.get("risk_score"),
    }


@app.get("/stats", tags=["Dashboard"], summary="Aggregate statistics")
def get_stats():
    alerts = list(_alert_store.values())
    if not alerts:
        return {"total": 0}
    priority_counts = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    risk_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for a in alerts:
        p = a.get("priority", "P4")
        priority_counts[p] = priority_counts.get(p, 0) + 1
        r = a.get("risk_level", "Low")
        risk_counts[r] = risk_counts.get(r, 0) + 1
    avg_risk = sum(a.get("risk_score", 0) for a in alerts) / len(alerts)
    return {
        "total_alerts": len(alerts),
        "priority_distribution": priority_counts,
        "risk_level_distribution": risk_counts,
        "average_risk_score": round(avg_risk, 2),
    }
