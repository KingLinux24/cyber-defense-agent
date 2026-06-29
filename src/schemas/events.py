from pydantic import BaseModel
from typing import Optional, Dict, Any, List

class SecurityEvent(BaseModel):
    event_id: str
    timestamp: str
    source: str  # auth, email, endpoint, network, cloud
    event_type: str  # login_failure, login_success, url_clicked, malware_alert, etc.

    user: Optional[str] = None
    host: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    url: Optional[str] = None

    severity_hint: Optional[str] = None  # low/medium/high/critical if the source provides it
    metadata: Dict[str, Any] = {}

class Incident(BaseModel):
    incident_id: str
    created_at: str
    title: str
    classification: str  # brute_force, phishing_click, malware, exfil_suspected, unknown
    severity: str        # low/medium/high/critical
    confidence: float    # 0-1
    entities: Dict[str, List[str]]  # users, hosts, ips, urls
    signals: List[str]
    summary: str
    recommended_actions: List[str]
    approved_actions: List[str] = []
    executed_actions: List[str] = []
    timeline: List[Dict[str, Any]] = []  # appended events + decision checkpoints
