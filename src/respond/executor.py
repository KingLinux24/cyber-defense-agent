import json
from pathlib import Path
from typing import Dict, Any, List

AUDIT = Path("data/processed/audit.jsonl")
AUDIT.parent.mkdir(parents=True, exist_ok=True)

def load_policy(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))

def audit_log(entry: Dict[str, Any]):
    with AUDIT.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")

def plan_actions(classification: str, playbooks: Dict[str, Any], action_policy: Dict[str, Any]) -> List[Dict[str, Any]]:
    pb = playbooks.get(classification, {})
    desired = pb.get("actions", [])
    allowed = set(action_policy["allowed_actions"])
    requires_approval = set(action_policy["requires_approval"])

    plan = []
    for a in desired:
        if a not in allowed:
            continue
        plan.append({
            "action": a,
            "requires_approval": (a in requires_approval)
        })
    return plan

def execute_actions(incident: dict, plan: List[Dict[str, Any]], approvals: Dict[str, bool]) -> dict:
    executed = []
    approved = []

    for step in plan:
        a = step["action"]
        if step["requires_approval"]:
            if approvals.get(a) is True:
                approved.append(a)
            else:
                # Not executed, just recorded as recommended
                audit_log({"incident_id": incident["incident_id"], "action": a, "status": "pending_approval"})
                continue

        # Execute safe, simulated actions
        if a == "create_ticket":
            audit_log({"incident_id": incident["incident_id"], "action": a, "status": "executed", "details": {"ticket_id": f"TCK-{incident['incident_id']}"}})
            executed.append(a)

        elif a == "notify_security_channel":
            audit_log({"incident_id": incident["incident_id"], "action": a, "status": "executed", "details": {"channel": "security-alerts"}})
            executed.append(a)

        elif a == "enrich_ioc_offline":
            audit_log({"incident_id": incident["incident_id"], "action": a, "status": "executed", "details": {"enrichment": "offline_stub"}})
            executed.append(a)

        elif a == "request_user_confirmation":
            audit_log({"incident_id": incident["incident_id"], "action": a, "status": "executed", "details": {"request": "Confirm if credentials were entered"}})
            executed.append(a)

        elif a.startswith("recommend_") or a == "generate_ir_playbook":
            # These are documented outputs; safe to "execute" as generation
            audit_log({"incident_id": incident["incident_id"], "action": a, "status": "executed"})
            executed.append(a)

        else:
            audit_log({"incident_id": incident["incident_id"], "action": a, "status": "skipped_unknown"})
            continue

    incident["approved_actions"] = approved
    incident["executed_actions"] = executed
    return incident
