"""
Threat intelligence enrichment.
Queries AbuseIPDB, VirusTotal, and AlienVault OTX.
Falls back gracefully when API keys are absent.
"""

import os
import logging
import requests
from functools import lru_cache

logger = logging.getLogger(__name__)

ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
VT_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
OTX_KEY = os.getenv("OTX_API_KEY", "")

_TIMEOUT = 5  # seconds


@lru_cache(maxsize=1024)
def check_abuseipdb(ip: str) -> dict:
    if not ABUSEIPDB_KEY:
        return {"abuseConfidenceScore": 0, "totalReports": 0, "source": "mock"}
    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=_TIMEOUT,
        )
        data = resp.json().get("data", {})
        return {
            "abuseConfidenceScore": data.get("abuseConfidenceScore", 0),
            "totalReports": data.get("totalReports", 0),
            "countryCode": data.get("countryCode", ""),
            "source": "abuseipdb",
        }
    except Exception as e:
        logger.warning("AbuseIPDB error for %s: %s", ip, e)
        return {"abuseConfidenceScore": 0, "totalReports": 0, "source": "error"}


@lru_cache(maxsize=1024)
def check_virustotal(ip: str) -> dict:
    if not VT_KEY:
        return {"malicious": 0, "harmless": 0, "source": "mock"}
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": VT_KEY},
            timeout=_TIMEOUT,
        )
        stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {
            "malicious": stats.get("malicious", 0),
            "harmless": stats.get("harmless", 0),
            "source": "virustotal",
        }
    except Exception as e:
        logger.warning("VirusTotal error for %s: %s", ip, e)
        return {"malicious": 0, "harmless": 0, "source": "error"}


@lru_cache(maxsize=1024)
def check_otx(ip: str) -> dict:
    if not OTX_KEY:
        return {"pulse_count": 0, "source": "mock"}
    try:
        resp = requests.get(
            f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
            headers={"X-OTX-API-KEY": OTX_KEY},
            timeout=_TIMEOUT,
        )
        data = resp.json()
        return {
            "pulse_count": data.get("pulse_info", {}).get("count", 0),
            "source": "otx",
        }
    except Exception as e:
        logger.warning("OTX error for %s: %s", ip, e)
        return {"pulse_count": 0, "source": "error"}


def enrich_alert(alert: dict) -> dict:
    """
    Adds threat intelligence data to a normalized alert dict.
    When no API keys are configured, uses source_reputation as a proxy
    so risk scores remain meaningful in demo/offline mode.
    """
    ip = alert.get("source_ip", "")

    if not any([ABUSEIPDB_KEY, VT_KEY, OTX_KEY]):
        # Offline/demo mode: derive threat score from source_reputation
        rep = float(alert.get("source_reputation", 0.0))
        threat_intel_score = round(rep, 4)
        alert["threat_intel"] = {
            "abuseipdb": {"abuseConfidenceScore": int(rep * 100), "totalReports": 0, "source": "mock"},
            "virustotal": {"malicious": 0, "harmless": 0, "source": "mock"},
            "otx": {"pulse_count": 0, "source": "mock"},
            "composite_score": threat_intel_score,
        }
        alert["threat_intel_score"] = threat_intel_score
        return alert

    abuse = check_abuseipdb(ip)
    vt = check_virustotal(ip)
    otx = check_otx(ip)

    abuse_score = abuse.get("abuseConfidenceScore", 0) / 100
    vt_score = min(vt.get("malicious", 0) / 10, 1.0)
    otx_score = min(otx.get("pulse_count", 0) / 5, 1.0)
    threat_intel_score = round((abuse_score * 0.5 + vt_score * 0.3 + otx_score * 0.2), 4)

    alert["threat_intel"] = {
        "abuseipdb": abuse,
        "virustotal": vt,
        "otx": otx,
        "composite_score": threat_intel_score,
    }
    alert["threat_intel_score"] = threat_intel_score
    return alert
