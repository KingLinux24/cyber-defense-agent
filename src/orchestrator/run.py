import json
from pathlib import Path
import pandas as pd

from src.detect.detectors import detect_bruteforce, detect_phishing_click, detect_malware_alert
from src.decide.decision import decide
from src.respond.executor import load_policy, plan_actions, execute_actions
from src.logging.write_case_json import write_case
from src.logging.write_case_md import write_case_md

EVENTS = Path("data/raw/events.jsonl")
ACTION_POLICY = Path("policies/action_policy.json")
PLAYBOOKS = Path("playbooks/playbooks.json")

def load_events() -> pd.DataFrame:
    rows = []
    with EVENTS.open("r", encoding="utf-8") as f:
        for line in f:
            rows.append(json.loads(line))
    df = pd.DataFrame(rows)
    # Ensure columns exist
    for c in ["user", "host", "src_ip", "url", "severity_hint"]:
        if c not in df.columns:
            df[c] = None
    return df

def main():
    action_policy = load_policy(ACTION_POLICY)
    playbooks = json.loads(PLAYBOOKS.read_text(encoding="utf-8"))

    df = load_events()

    candidates = []
    candidates += detect_bruteforce(df)
    candidates += detect_phishing_click(df)
    candidates += detect_malware_alert(df)

    # Demo approvals (in real use, approvals come from a human or ticket workflow)
    approvals = {
        "recommend_block_ip": False,
        "recommend_password_reset": True,
        "recommend_isolate_host": False
    }

    for cand in candidates:
        inc = decide(cand, playbooks).model_dump()

        plan = plan_actions(inc["classification"], playbooks, action_policy)
        inc["timeline"].append({"type": "plan", "data": plan})

        inc = execute_actions(inc, plan, approvals)
        inc["timeline"].append({"type": "response", "data": {"executed": inc["executed_actions"], "approved": inc["approved_actions"]}})

        # Write case files
        write_case(inc, Path(f"docs/cases/{inc['incident_id']}.json"))
        write_case_md(inc, Path(f"docs/cases/{inc['incident_id']}.md"))

if __name__ == "__main__":
    main()
