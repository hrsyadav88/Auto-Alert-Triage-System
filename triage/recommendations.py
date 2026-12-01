"""Automated incident response recommendations per alert type."""

PLAYBOOKS: dict[str, str] = {
    "Brute Force": "Block source IP via firewall. Reset compromised account credentials. Enable MFA. Review auth logs.",
    "Port Scan": "Block source IP. Verify no lateral movement occurred. Review exposed services.",
    "SQL Injection": "Block source IP. Sanitize input validation. Patch web application. Review DB access logs.",
    "XSS Attempt": "Sanitize input/output. Apply Content Security Policy headers. Review session tokens.",
    "Malware Download": "Isolate endpoint immediately. Run full AV scan. Capture memory image for forensics.",
    "Phishing Email": "Disable user account. Investigate mailbox for credential exposure. Alert affected users.",
    "Ransomware Activity": "IMMEDIATE: Isolate all affected hosts. Activate Incident Response plan. Preserve backups offline.",
    "Privilege Escalation": "Revoke elevated permissions. Review sudo/admin logs. Audit IAM policies.",
    "Lateral Movement": "Segment affected network. Identify compromised credentials. Conduct full IR sweep.",
    "Data Exfiltration": "Block egress traffic. Identify exfiltrated data scope. Notify DPO if PII involved.",
    "SMB Suspicious": "Patch EternalBlue/MS17-010. Disable SMBv1. Isolate affected host.",
    "DNS Tunneling": "Block suspicious DNS queries. Inspect DNS logs. Check for C2 beaconing.",
    "C2 Communication": "Block outbound IP/domain. Isolate endpoint. Conduct full malware analysis.",
    "Failed Login": "Monitor for continued attempts. Consider temporary account lockout. Review access patterns.",
    "Anomalous Traffic": "Capture full packet data. Baseline normal traffic and investigate deviations.",
}

DEFAULT_REC = "Investigate alert details. Correlate with other events. Escalate if activity persists."

MITRE_MAP: dict[str, str] = {
    "Brute Force": "T1110 – Brute Force",
    "Port Scan": "T1046 – Network Service Discovery",
    "SQL Injection": "T1190 – Exploit Public-Facing Application",
    "XSS Attempt": "T1059 – Command and Scripting Interpreter",
    "Malware Download": "T1105 – Ingress Tool Transfer",
    "Phishing Email": "T1566 – Phishing",
    "Ransomware Activity": "T1486 – Data Encrypted for Impact",
    "Privilege Escalation": "T1068 – Exploitation for Privilege Escalation",
    "Lateral Movement": "T1021 – Remote Services",
    "Data Exfiltration": "T1041 – Exfiltration Over C2 Channel",
    "SMB Suspicious": "T1021.002 – Remote Services: SMB/Windows Admin Shares",
    "DNS Tunneling": "T1071.004 – Application Layer Protocol: DNS",
    "C2 Communication": "T1071 – Application Layer Protocol (C2)",
    "Failed Login": "T1078 – Valid Accounts",
    "Anomalous Traffic": "T1040 – Network Sniffing",
}


def get_recommendation(alert: dict) -> dict:
    alert_type = alert.get("alert_type", "")
    alert["recommendation"] = PLAYBOOKS.get(alert_type, DEFAULT_REC)
    alert["mitre_technique"] = MITRE_MAP.get(alert_type, "Unknown")
    return alert
