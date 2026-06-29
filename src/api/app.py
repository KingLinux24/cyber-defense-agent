from fastapi import FastAPI
from pydantic import BaseModel
from pathlib import Path
import json
import pandas as pd

from src.detect.detectors import detect_bruteforce, detect_phishing_click, detect_malware_alert
from src.decide.decision import decide
from src.respond.executor import load_policy, plan_actions
from src.schemas.events import SecurityEvent

app = FastAPI(title="Autonomous Cyber Defense Agent", version="1.0")

action_policy = load_policy(Path("policies/action_policy.json"))
playbooks = json.loads(Path("playbooks/playbooks.json").read_text(encoding="utf-8"))

class Batch(BaseModel):
    events: list[SecurityEvent]

@app.post("/analyze")
def analyze(batch: Batch):
    rows = [e.model_dump() for e in batch.events]
    df = pd.DataFrame(rows)
    for c in ["user", "host", "src_ip", "url", "severity_hint"]:
        if c not in df.columns:
            df[c] = None

    candidates = []
    candidates += detect_bruteforce(df)
    candidates += detect_phishing_click(df)
    candidates += detect_malware_alert(df)

    incidents = []
    for cand in candidates:
        inc = decide(cand, playbooks).model_dump()
        inc["planned_actions"] = plan_actions(inc["classification"], playbooks, action_policy)
        incidents.append(inc)

    return {"candidate_count": len(candidates), "incidents": incidents}
