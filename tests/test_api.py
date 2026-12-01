"""Integration tests for the FastAPI endpoints."""

import sys
import os
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from api.app import app

client = TestClient(app)


def test_health():
    resp = client.get("/")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_process_alert():
    payload = {
        "source_ip": "45.23.12.44",
        "destination_ip": "192.168.1.1",
        "protocol": "TCP",
        "port": 445,
        "severity": "High",
        "alert_type": "Brute Force",
        "alert_frequency": 10,
        "source_reputation": 0.8,
        "description": "Test alert",
    }
    resp = client.post("/alert", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert "risk_score" in data
    assert "priority" in data
    assert "recommendation" in data
    assert data["priority"] in ("P1", "P2", "P3", "P4")
    return data["alert_id"]


def test_list_alerts():
    resp = client.get("/alerts")
    assert resp.status_code == 200
    data = resp.json()
    assert "total" in data
    assert "alerts" in data


def test_high_priority_alerts():
    resp = client.get("/alerts/high")
    assert resp.status_code == 200


def test_get_alert_not_found():
    resp = client.get("/alerts/NONEXISTENT")
    assert resp.status_code == 404


def test_risk_score_endpoint():
    # Submit an alert first
    payload = {
        "source_ip": "1.2.3.4",
        "protocol": "HTTP",
        "port": 80,
        "severity": "Critical",
        "alert_type": "SQL Injection",
        "alert_frequency": 20,
        "source_reputation": 0.9,
    }
    submit = client.post("/alert", json=payload)
    alert_id = submit.json()["alert_id"]

    resp = client.get(f"/risk-score/{alert_id}")
    assert resp.status_code == 200
    assert "risk_score" in resp.json()


def test_recommendations_endpoint():
    payload = {
        "source_ip": "5.5.5.5",
        "protocol": "TCP",
        "port": 22,
        "severity": "High",
        "alert_type": "Brute Force",
        "alert_frequency": 30,
        "source_reputation": 0.85,
    }
    submit = client.post("/alert", json=payload)
    alert_id = submit.json()["alert_id"]

    resp = client.get(f"/recommendations/{alert_id}")
    assert resp.status_code == 200
    data = resp.json()
    assert "recommendation" in data
    assert "mitre_technique" in data


def test_stats_endpoint():
    resp = client.get("/stats")
    assert resp.status_code == 200
