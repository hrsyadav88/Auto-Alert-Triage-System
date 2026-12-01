# 🛡️ Auto Alert Triage System

> **AI-Powered SOC Alert Triage and Prioritization Platform**  
> Reduces alert fatigue by combining ML classification, threat intelligence enrichment, risk scoring, and automated response playbooks.

[![CI](https://github.com/YOUR_USERNAME/Auto-Alert-Triage-System/actions/workflows/ci.yml/badge.svg)](https://github.com/YOUR_USERNAME/Auto-Alert-Triage-System/actions)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.111-green)](https://fastapi.tiangolo.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## Overview

Modern SOC teams face thousands of alerts daily, with up to **95% being false positives**. This system automates the triage pipeline:

```
Raw Alerts → Normalize → ML Classify → Enrich (TI) → Risk Score → Prioritize → Recommend
```

**Key metrics this system targets:**
- Reduce analyst time per alert by ~70%
- Surface P1/P2 threats with high confidence
- Map every alert to MITRE ATT&CK techniques
- Provide playbook-driven response recommendations automatically

---

## Screenshots

| Overview Dashboard | Alert Queue |
|---|---|
| ![Overview](docs/screenshots/overview.jpg) | ![Alert Queue](docs/screenshots/alert_queue.jpg) |

| Submit Alert — Live Pipeline | Automated Recommendations |
|---|---|
| ![Submit](docs/screenshots/submit_alert_result.jpg) | ![Recommendations](docs/screenshots/recommendations.jpg) |

---

## Architecture

```
+----------------+       +---------------------+       +----------------------+
| Alert Sources  |  -->  | Alert Ingestion API |  -->  | Alert Normalization  |
| (SIEM / API)   |       | (FastAPI)           |       +----------+-----------+
+----------------+       +---------------------+                  |
                                                                   v
                                              +-----------------------+
                                              | Feature Extraction    |
                                              | ML Classification     |
                                              | (Random Forest)       |
                                              +-----------+-----------+
                                                          |
                                              +-----------v-----------+
                                              | Threat Intel Enrich   |
                                              | AbuseIPDB / VT / OTX  |
                                              +-----------+-----------+
                                                          |
                                              +-----------v-----------+
                                              | Risk Scoring Engine   |
                                              | Prioritization (P1-P4)|
                                              +-----------+-----------+
                                                          |
                                              +-----------v-----------+
                                              | Dashboard + Reports   |
                                              | (Streamlit)           |
                                              +-----------------------+
```

---

## Features

| Feature | Description |
|---|---|
| 🤖 **ML Classification** | Random Forest classifies True/False Positive alerts |
| 🌐 **Threat Intel Enrichment** | AbuseIPDB, VirusTotal, AlienVault OTX integration |
| 📊 **Risk Scoring** | Weighted formula: Severity + TI + Frequency + ML Prob |
| 🚨 **Auto Prioritization** | P1–P4 triage tiers based on risk score |
| 🗺️ **MITRE ATT&CK Mapping** | Every alert mapped to ATT&CK technique ID |
| 💡 **Response Playbooks** | Automated remediation recommendations per alert type |
| 🖥️ **Streamlit Dashboard** | Interactive SOC dashboard with charts and alert queue |
| ⚡ **FastAPI Backend** | REST API for SIEM/SOAR integration |
| 🐳 **Docker Ready** | One-command deployment |

---

## Dataset

Synthetic dataset generated from SIEM alert patterns, with fields:

| Field | Description |
|---|---|
| `alert_id` | Unique alert identifier |
| `timestamp` | ISO-8601 event time |
| `source_ip` | Originating IP address |
| `destination_ip` | Target IP address |
| `protocol` | Network protocol |
| `port` | Destination port |
| `severity` | Low / Medium / High / Critical |
| `alert_type` | Type of alert (Brute Force, SQL Injection, etc.) |
| `alert_frequency` | Count of similar events in the window |
| `source_reputation` | Normalised reputation score (0–1) |
| `outcome` | True Positive / False Positive (label) |

---

## Risk Scoring Formula

```
Risk Score = (Severity × 0.4 + ThreatIntel × 0.3 + Frequency × 0.2 + ML_Prob × 0.1) × 100
```

| Score | Level | Priority |
|---|---|---|
| 81–100 | Critical | P1 |
| 61–80 | High | P2 |
| 31–60 | Medium | P3 |
| 0–30 | Low | P4 |

---

## Installation

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/Auto-Alert-Triage-System.git
cd Auto-Alert-Triage-System

# 2. Create virtual environment
python -m venv venv
venv\Scripts\activate   # Windows
# source venv/bin/activate  # Linux/Mac

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure API keys (optional — system works without them in mock mode)
cp .env.example .env
# Edit .env with your AbuseIPDB / VirusTotal / OTX keys

# 5. Generate dataset
python data/generate_dataset.py

# 6. Train the ML model
python models/train_model.py
```

---

## Usage

### Run FastAPI Backend

```bash
uvicorn api.app:app --reload --host 0.0.0.0 --port 8000
```

API docs: http://localhost:8000/docs

### Run Streamlit Dashboard

```bash
streamlit run dashboards/streamlit_dashboard.py
```

Dashboard: http://localhost:8501

### Run Tests

```bash
pytest tests/ -v
```

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/alert` | Submit alert for triage |
| `GET` | `/alerts` | List all triaged alerts |
| `GET` | `/alerts/high` | P1 and P2 alerts only |
| `GET` | `/alerts/{id}` | Get alert by ID |
| `GET` | `/risk-score/{id}` | Get risk score |
| `GET` | `/recommendations/{id}` | Get response recommendations |
| `GET` | `/stats` | Aggregate statistics |

**Example — Submit Alert:**

```bash
curl -X POST http://localhost:8000/alert \
  -H "Content-Type: application/json" \
  -d '{
    "source_ip": "185.220.101.42",
    "protocol": "TCP",
    "port": 22,
    "severity": "High",
    "alert_type": "Brute Force",
    "alert_frequency": 25,
    "source_reputation": 0.9
  }'
```

**Response:**

```json
{
  "alert_id": "ALT-A1B2C3D4",
  "risk_score": 87.5,
  "risk_level": "Critical",
  "priority": "P1",
  "recommendation": "Block source IP via firewall. Reset compromised account credentials...",
  "mitre_technique": "T1110 – Brute Force"
}
```

---

## Docker Deployment

```bash
docker-compose up --build
```

| Service | URL |
|---|---|
| FastAPI | http://localhost:8000 |
| Streamlit | http://localhost:8501 |

---

## Project Structure

```
Auto-Alert-Triage-System/
├── data/
│   ├── generate_dataset.py    # Synthetic dataset generator
│   └── raw_alerts.csv         # Generated dataset
├── models/
│   ├── train_model.py         # ML training script
│   ├── predictor.py           # Inference wrapper
│   └── alert_classifier.pkl   # Saved model
├── api/
│   └── app.py                 # FastAPI application
├── dashboards/
│   └── streamlit_dashboard.py # Streamlit SOC dashboard
├── triage/
│   ├── ingestion.py           # Full pipeline orchestrator
│   ├── normalization.py       # Alert normalization
│   ├── enrichment.py          # Threat intelligence
│   ├── scoring.py             # Risk scoring engine
│   ├── prioritization.py      # P1–P4 triage
│   └── recommendations.py     # Response playbooks
├── tests/
│   ├── test_scoring.py        # Unit tests
│   └── test_api.py            # API integration tests
├── .github/workflows/ci.yml   # GitHub Actions CI
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── README.md
```

---

## Future Work

- [ ] SHAP explainability for ML predictions
- [ ] LLM-powered SOC Copilot ("explain why this alert is critical")
- [ ] Real-time streaming with Apache Kafka
- [ ] MongoDB persistence layer
- [ ] Slack/Teams alerting integration
- [ ] Alert correlation engine (group related events)

---

## Skills Demonstrated

`SOC Automation` · `Threat Intelligence` · `Machine Learning` · `SIEM Concepts` · `Incident Response` · `FastAPI` · `Streamlit` · `Docker` · `MITRE ATT&CK` · `Python`

---

## License

MIT License — see [LICENSE](LICENSE) for details.
