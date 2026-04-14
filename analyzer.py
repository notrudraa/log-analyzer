import re
from datetime import datetime

failed_attempts = {}

def analyze_log(line):
    alerts = []
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    ip_pattern = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
    ips = re.findall(ip_pattern, line)

    for ip in ips:

        if not ip.startswith("192.168"):
            alerts.append(("Suspicious IP", ip, "Medium"))

        if "failed" in line.lower():
            failed_attempts[ip] = failed_attempts.get(ip, 0) + 1

            if failed_attempts[ip] >= 5:
                alerts.append(("Brute Force Attack", ip, "High"))

    return alerts, timestamp