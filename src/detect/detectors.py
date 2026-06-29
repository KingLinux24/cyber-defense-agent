from collections import defaultdict
from typing import List, Dict, Any
import pandas as pd

def detect_bruteforce(df: pd.DataFrame) -> List[Dict[str, Any]]:
    # brute force: many failures for (user, src_ip) in short time, optionally followed by success
    out = []
    auth = df[df["source"] == "auth"].copy()
    if auth.empty:
        return out

    auth["is_fail"] = (auth["event_type"] == "login_failure").astype(int)
    auth["is_success"] = (auth["event_type"] == "login_success").astype(int)

    grp = auth.groupby(["user", "src_ip"]).agg(
        failures=("is_fail", "sum"),
        successes=("is_success", "sum")
    ).reset_index()

    suspicious = grp[(grp["failures"] >= 25) | ((grp["failures"] >= 10) & (grp["successes"] >= 1))]
    for _, r in suspicious.iterrows():
        out.append({
            "candidate_type": "brute_force",
            "key": f"{r['user']}|{r['src_ip']}",
            "metrics": {"failures": int(r["failures"]), "successes": int(r["successes"])},
            "entities": {"users": [r["user"]], "ips": [r["src_ip"]], "hosts": [], "urls": []},
            "signals": ["high_failures"] + (["success_after_failures"] if r["successes"] >= 1 else [])
        })
    return out

def detect_phishing_click(df: pd.DataFrame) -> List[Dict[str, Any]]:
    out = []
    clicks = df[(df["source"] == "email") & (df["event_type"] == "url_clicked")]
    for _, r in clicks.iterrows():
        out.append({
            "candidate_type": "phishing_click",
            "key": f"{r.get('user','unknown')}|{r.get('url','')}",
            "metrics": {},
            "entities": {"users": [r.get("user")], "ips": [], "hosts": [], "urls": [r.get("url")]},
            "signals": ["user_clicked_url"]
        })
    return out

def detect_malware_alert(df: pd.DataFrame) -> List[Dict[str, Any]]:
    out = []
    mw = df[(df["source"] == "endpoint") & (df["event_type"] == "malware_alert")]
    for _, r in mw.iterrows():
        out.append({
            "candidate_type": "malware",
            "key": f"{r.get('host','unknown')}|{r.get('user','unknown')}",
            "metrics": {"severity_hint": r.get("severity_hint", "")},
            "entities": {"users": [r.get("user")], "ips": [], "hosts": [r.get("host")], "urls": []},
            "signals": ["endpoint_malware_alert"]
        })
    return out
