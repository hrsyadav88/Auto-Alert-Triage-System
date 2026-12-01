"""
Generates a synthetic SIEM alert dataset for training and demo purposes.
Run once: python data/generate_dataset.py
"""

import pandas as pd
import numpy as np
import random
import os
from datetime import datetime, timedelta

random.seed(42)
np.random.seed(42)

ALERT_TYPES = [
    "Brute Force", "Port Scan", "SQL Injection", "XSS Attempt",
    "Malware Download", "Phishing Email", "Ransomware Activity",
    "Privilege Escalation", "Lateral Movement", "Data Exfiltration",
    "SMB Suspicious", "DNS Tunneling", "C2 Communication",
    "Failed Login", "Anomalous Traffic",
]

PROTOCOLS = ["TCP", "UDP", "ICMP", "HTTP", "HTTPS", "DNS", "SMB"]

SEVERITIES = ["Low", "Medium", "High", "Critical"]

SEVERITY_WEIGHTS = {
    "Brute Force": "High",
    "Port Scan": "Medium",
    "SQL Injection": "Critical",
    "XSS Attempt": "Medium",
    "Malware Download": "Critical",
    "Phishing Email": "High",
    "Ransomware Activity": "Critical",
    "Privilege Escalation": "Critical",
    "Lateral Movement": "High",
    "Data Exfiltration": "Critical",
    "SMB Suspicious": "Medium",
    "DNS Tunneling": "High",
    "C2 Communication": "Critical",
    "Failed Login": "Low",
    "Anomalous Traffic": "Low",
}

# IPs with known bad reputation (synthetic)
BAD_IPS = [
    "185.220.101.42", "23.234.200.144", "194.165.16.11",
    "45.142.212.100", "91.108.4.0", "198.199.70.1",
    "5.188.206.14", "77.73.133.84",
]

INTERNAL_SUBNETS = ["192.168.1.", "10.0.0.", "172.16.0."]


def random_ip(internal=False, bad=False):
    if bad and random.random() < 0.4:
        return random.choice(BAD_IPS)
    if internal:
        subnet = random.choice(INTERNAL_SUBNETS)
        return subnet + str(random.randint(1, 254))
    return f"{random.randint(1,254)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"


def generate_alert(alert_id, base_time):
    alert_type = random.choice(ALERT_TYPES)
    severity = SEVERITY_WEIGHTS.get(alert_type, random.choice(SEVERITIES))

    # True positives cluster on critical/high alert types from bad IPs
    is_true_positive = (
        severity in ("Critical", "High") and random.random() < 0.65
    ) or (
        severity in ("Low", "Medium") and random.random() < 0.15
    )

    timestamp = base_time + timedelta(seconds=random.randint(0, 86400))
    src_ip = random_ip(internal=False, bad=is_true_positive)
    dst_ip = random_ip(internal=True)
    port = random.choice([22, 23, 25, 53, 80, 443, 445, 3389, 8080, 8443, random.randint(1024, 65535)])
    protocol = random.choice(PROTOCOLS)

    alert_frequency = random.randint(1, 50) if is_true_positive else random.randint(1, 10)
    source_reputation = round(random.uniform(0.5, 1.0), 2) if is_true_positive else round(random.uniform(0.0, 0.4), 2)

    return {
        "alert_id": f"ALT-{alert_id:05d}",
        "timestamp": timestamp.isoformat(),
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "protocol": protocol,
        "port": port,
        "severity": severity,
        "alert_type": alert_type,
        "alert_frequency": alert_frequency,
        "source_reputation": source_reputation,
        "description": f"{alert_type} detected from {src_ip}:{port} via {protocol}",
        "outcome": "True Positive" if is_true_positive else "False Positive",
    }


def main():
    base_time = datetime(2024, 1, 1, 0, 0, 0)
    n_samples = 5000

    records = [generate_alert(i, base_time) for i in range(1, n_samples + 1)]
    df = pd.DataFrame(records)

    out_dir = os.path.dirname(__file__)
    raw_path = os.path.join(out_dir, "raw_alerts.csv")
    df.to_csv(raw_path, index=False)

    tp = (df["outcome"] == "True Positive").sum()
    fp = (df["outcome"] == "False Positive").sum()
    print(f"Dataset saved: {len(df)} alerts | True Positives: {tp} | False Positives: {fp}")
    print(f"File: {raw_path}")


if __name__ == "__main__":
    main()
