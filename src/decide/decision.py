from datetime import datetime
from typing import Dict, Any
from src.schemas.events import Incident

SEV_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

def decide(candidate: Dict[str, Any], playbooks: Dict[str, Any]) -> Incident:
    ctype = candidate["candidate_type"]

    # Severity rules (deterministic)
    severity = "medium"
    confidence = 0.7

    if ctype == "brute_force":
        fails = candidate["metrics"].get("failures", 0)
        succ = candidate["metrics"].get("successes", 0)
        if succ >= 1:
            severity = "high"
            confidence = 0.9
        elif fails >= 50:
            severity = "high"
            confidence = 0.85
        else:
            severity = "medium"
            confidence = 0.75

    if ctype == "phishing_click":
        severity = "high"
        confidence = 0.85

    if ctype == "malware":
        hint = (candidate["metrics"].get("severity_hint") or "").lower()
        if hint in {"high", "critical"}:
            severity = "high"
            confidence = 0.9
        else:
            severity = "medium"
            confidence = 0.8

    pb = playbooks.get(ctype, {})
    title = pb.get("title", f"Security Incident: {ctype}")

    inc = Incident(
        incident_id=f"INC-{abs(hash(candidate['key'])) % 10_000_000:07d}",
        created_at=datetime.utcnow().isoformat() + "Z",
        title=title,
        classification=ctype,
        severity=severity,
        confidence=float(round(confidence, 2)),
        entities=candidate["entities"],
        signals=candidate["signals"],
        summary=f"Detected {ctype} based on signals: {', '.join(candidate['signals'])}.",
        recommended_actions=pb.get("recommended_actions_text", [])
    )

    inc.timeline.append({"type": "candidate", "data": candidate})
    inc.timeline.append({"type": "decision", "data": {"severity": severity, "confidence": inc.confidence}})
    return inc
