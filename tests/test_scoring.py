"""Unit tests for the scoring and prioritization modules."""

import pytest
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from triage.scoring import compute_risk_score, classify_risk, score_alert
from triage.prioritization import assign_priority, prioritize_alert
from triage.normalization import normalize_alert
from triage.recommendations import get_recommendation


class TestRiskScoring:
    def test_max_score(self):
        score = compute_risk_score("Critical", 1.0, 50, 1.0)
        assert score == 100.0

    def test_min_score(self):
        score = compute_risk_score("Low", 0.0, 0, 0.0)
        assert score == 10.0  # Low severity (1/4) × 0.4 × 100 = 10.0

    def test_medium_case(self):
        score = compute_risk_score("High", 0.5, 10, 0.7)
        assert 0 < score < 100

    def test_score_capped_at_100(self):
        score = compute_risk_score("Critical", 1.0, 999, 1.0)
        assert score <= 100.0


class TestClassifyRisk:
    def test_critical(self):
        assert classify_risk(90) == "Critical"

    def test_high(self):
        assert classify_risk(70) == "High"

    def test_medium(self):
        assert classify_risk(50) == "Medium"

    def test_low(self):
        assert classify_risk(20) == "Low"

    def test_boundary_critical(self):
        assert classify_risk(81) == "Critical"

    def test_boundary_high(self):
        assert classify_risk(61) == "High"


class TestPrioritization:
    def test_p1(self):
        assert assign_priority(85) == "P1"

    def test_p2(self):
        assert assign_priority(65) == "P2"

    def test_p3(self):
        assert assign_priority(45) == "P3"

    def test_p4(self):
        assert assign_priority(20) == "P4"


class TestNormalization:
    def test_basic_normalization(self):
        raw = {"src": "1.1.1.1", "port": "445", "sev": "high"}
        result = normalize_alert(raw)
        assert result["source_ip"] == "1.1.1.1"
        assert result["port"] == 445
        assert result["severity"] == "High"

    def test_missing_fields_default(self):
        result = normalize_alert({})
        assert result["severity"] == "Low"
        assert result["port"] == 0

    def test_protocol_uppercase(self):
        raw = {"protocol": "tcp"}
        result = normalize_alert(raw)
        assert result["protocol"] == "TCP"


class TestRecommendations:
    def test_known_alert_type(self):
        alert = {"alert_type": "Brute Force"}
        result = get_recommendation(alert)
        assert "Block" in result["recommendation"]
        assert "T1110" in result["mitre_technique"]

    def test_unknown_alert_type(self):
        alert = {"alert_type": "WeirdUnknownThreat"}
        result = get_recommendation(alert)
        assert result["recommendation"] != ""


class TestScoreAlert:
    def test_score_alert_mutates(self):
        alert = {"severity": "High", "threat_intel_score": 0.8, "alert_frequency": 15}
        score_alert(alert, ml_probability=0.9)
        assert "risk_score" in alert
        assert "risk_level" in alert
