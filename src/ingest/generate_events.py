import json
import random
from datetime import datetime, timedelta
from pathlib import Path

OUT = Path("data/raw/events.jsonl")
OUT.parent.mkdir(parents=True, exist_ok=True)

def iso(base, seconds):
    return (base + timedelta(seconds=seconds)).isoformat() + "Z"

def main():
    base = datetime.utcnow() - timedelta(hours=6)
    events = []

    # Normal auth noise
    for i in range(500):
        events.append({
            "event_id": f"EVT-{i:05d}",
            "timestamp": iso(base, i * 20),
            "source": "auth",
            "event_type": random.choice(["login_success", "login_failure"]),
            "user": random.choice(["alice", "bob", "carol"]),
            "host": random.choice(["idp-01", "vpn-01"]),
            "src_ip": random.choice(["10.0.1.10", "10.0.1.11"]),
            "metadata": {"auth_type": random.choice(["web", "vpn"])}
        })

    # Brute force pattern
    for j in range(80):
        events.append({
            "event_id": f"BF-{j:05d}",
            "timestamp": iso(base, 12000 + j * 5),
            "source": "auth",
            "event_type": "login_failure",
            "user": "alice",
            "host": "idp-01",
            "src_ip": "203.0.113.55",
            "metadata": {"reason": "bad_password"}
        })
    events.append({
        "event_id": "BF-SUCCESS",
        "timestamp": iso(base, 12450),
        "source": "auth",
        "event_type": "login_success",
        "user": "alice",
        "host": "idp-01",
        "src_ip": "203.0.113.55",
        "metadata": {"geo_country": "RU"}
    })

    # Phishing click
    events.append({
        "event_id": "PH-00001",
        "timestamp": iso(base, 15000),
        "source": "email",
        "event_type": "url_clicked",
        "user": "bob",
        "url": "http://secure-paypal-login-update.com",
        "metadata": {"mailbox": "bob@company.com"}
    })

    # Malware alert
    events.append({
        "event_id": "MW-00001",
        "timestamp": iso(base, 17000),
        "source": "endpoint",
        "event_type": "malware_alert",
        "host": "wkst-02",
        "user": "carol",
        "severity_hint": "high",
        "metadata": {"family": "generic.trojan", "file_hash": "a"*64}
    })

    random.shuffle(events)

    with OUT.open("w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")

if __name__ == "__main__":
    main()
