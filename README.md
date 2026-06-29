Here's a comprehensive, detailed README for your cyber defense agent:

```markdown
# End-to-End Autonomous Cyber Defense Agent

A production-grade, safe-by-design autonomous cyber defense system that detects security threats, makes intelligent decisions, and executes bounded response actions with full audit trails.

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Key Features](#key-features)
- [Security & Safety Model](#security--safety-model)
- [Installation](#installation)
- [Project Structure](#project-structure)
- [Data Models](#data-models)
- [Detection Layer](#detection-layer)
- [Decision Engine](#decision-engine)
- [Response System](#response-system)
- [Audit & Compliance](#audit--compliance)
- [Usage](#usage)
- [API Documentation](#api-documentation)
- [Configuration](#configuration)
- [Extending the System](#extending-the-system)
- [Testing](#testing)
- [Limitations & Future Work](#limitations--future-work)
- [License](#license)

## Overview

This project implements a complete autonomous cyber defense pipeline that processes security telemetry, detects threats, classifies incidents, and executes response actions. The system is designed with safety as a core principle - all actions are bounded, auditable, and require human approval for impactful operations.

### Problem Statement

Security operations centers (SOCs) are overwhelmed with alerts and lack the resources to investigate every potential threat. Automated response systems can help, but they must be:
- **Safe**: Never perform destructive actions without approval
- **Transparent**: Full audit trails for compliance
- **Explainable**: Clear reasoning for every decision
- **Configurable**: Adaptable to different environments

### Solution

This agent provides:
1. **Multi-source event ingestion** from auth, email, endpoint, network, and cloud sources
2. **Rule-based detection** for common attack patterns (brute force, phishing, malware)
3. **Deterministic decision engine** with severity scoring and confidence metrics
4. **Guardrailed response execution** with approval workflows
5. **Comprehensive audit logging** for compliance and forensics
6. **Human-readable case files** in JSON and Markdown formats

## Architecture

The system follows a **Detect → Decide → Respond → Audit** pipeline:

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Event Ingest   │───▶│   Detection     │───▶│   Decision      │───▶│   Response      │
│                 │    │   Layer         │    │   Engine        │    │   Executor      │
│ - Auth logs     │    │ - Brute Force   │    │ - Classification│    │ - Safe Actions  │
│ - Email logs    │    │ - Phishing      │    │ - Severity      │    │ - Approvals     │
│ - Endpoint logs │    │ - Malware       │    │ - Confidence    │    │ - Audit Log     │
│ - Network logs  │    │ - Custom        │    │ - Summary       │    │                 │
└─────────────────┘    └─────────────────┘    └─────────────────┘    └─────────────────┘
                                                                              │
                                                                              ▼
                                                                      ┌─────────────────┐
                                                                      │   Case Files    │
                                                                      │ - JSON          │
                                                                      │ - Markdown      │
                                                                      └─────────────────┘
```

### Component Details

#### 1. Event Ingestion (`src/ingest/`)
- Generates synthetic security telemetry for testing
- Supports multiple event sources (auth, email, endpoint, network, cloud)
- Outputs events in JSONL format for streaming processing

#### 2. Detection Layer (`src/detect/`)
- Processes raw events to identify suspicious patterns
- Groups events by entity (user, IP, host, URL)
- Outputs candidate incidents with signals and metrics

#### 3. Decision Engine (`src/decide/`)
- Classifies candidates into incident types
- Assigns severity levels (low/medium/high/critical)
- Calculates confidence scores (0-1)
- Generates human-readable summaries

#### 4. Response Executor (`src/respond/`)
- Plans actions based on incident classification
- Filters actions against safety policies
- Executes safe actions automatically
- Requires approval for impactful actions
- Logs all actions to audit trail

#### 5. Case Management (`src/logging/`)
- Generates structured JSON case files
- Creates human-readable Markdown reports
- Maintains incident timelines
- Preserves evidence for forensics

## Key Features

### Multi-Source Telemetry Support
- **Authentication**: Login attempts, failures, successes
- **Email**: URL clicks, attachments, sender analysis
- **Endpoint**: Malware alerts, process execution, file changes
- **Network**: Connection attempts, port scans, data transfer
- **Cloud**: API calls, resource changes, access patterns

### Intelligent Detection
- **Brute Force Detection**: Identifies credential stuffing attacks
- **Phishing Detection**: Catches malicious URL clicks
- **Malware Detection**: Processes EDR alerts
- **Extensible**: Easy to add custom detectors

### Safe Response System
- **Allowed Actions**: Ticket creation, notifications, IOC enrichment
- **Approval Required**: IP blocking, password resets, host isolation
- **Forbidden Actions**: Data deletion, remote commands, account disabling
- **Audit Trail**: Every action logged with full context

### Comprehensive Reporting
- **JSON Case Files**: Machine-readable for integration
- **Markdown Reports**: Human-readable for analysts
- **Timeline Views**: Chronological incident history
- **Evidence Tracking**: All signals and decisions preserved

## Security & Safety Model

### Action Policy Framework

The system implements a three-tier action policy:

#### Allowed Actions (Auto-Execute)
```json
{
  "create_ticket": "Create incident ticket in ticketing system",
  "notify_security_channel": "Send alert to security team",
  "enrich_ioc_offline": "Enrich indicators offline without external calls",
  "request_user_confirmation": "Ask user to confirm suspicious activity",
  "recommend_block_ip": "Recommend IP blocking (requires approval)",
  "recommend_password_reset": "Recommend password reset (requires approval)",
  "recommend_isolate_host": "Recommend host isolation (requires approval)",
  "generate_ir_playbook": "Generate incident response playbook"
}
```

#### Requires Approval (Human-in-the-Loop)
- IP blocking recommendations
- Password reset recommendations
- Host isolation recommendations

These actions are documented and presented for approval but never executed automatically.

#### Forbidden Actions (Never Execute)
```json
{
  "delete_data": "Never delete any data",
  "run_remote_commands": "Never execute commands on remote systems",
  "disable_accounts": "Never disable user accounts",
  "deploy_payloads": "Never deploy any payloads or scripts",
  "scan_external_targets": "Never scan external networks",
  "exfiltrate_data": "Never transfer data externally"
}
```

### Safety Guarantees

1. **No Offensive Operations**: The system never performs attacks or exploitation
2. **No Uncontrolled Remediation**: All impactful actions require approval
3. **Full Audit Trail**: Every decision and action is logged
4. **Deterministic Behavior**: Rule-based logic ensures predictable outcomes
5. **Reversible Actions**: All executed actions can be reversed if needed

## Installation

### Prerequisites

- Python 3.9 or higher
- pip package manager
- Git

### Setup Steps

```bash
# Clone the repository
git clone https://github.com/KingLinux24/cyber-defense-agent.git
cd cyber-defense-agent

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Upgrade pip
pip install --upgrade pip

# Install dependencies
pip install -r requirements.txt

# Verify installation
python -c "import pydantic, pandas, fastapi; print('Installation successful')"
```

### Environment Configuration

Create a `.env` file from the example:

```bash
cp .env.example .env
```

Configure optional LLM integration (for enhanced summarization):

```env
LLM_PROVIDER=openai  # or anthropic, none
LLM_API_KEY=your_api_key_here
LLM_MODEL=gpt-4
```

## Project Structure

```
cyber-defense-agent/
├── data/
│   ├── raw/                   # Input event data
│   │   └── events.jsonl      # Synthetic security events
│   └── processed/             # Processed data and logs
│       └── audit.jsonl       # Action audit trail
├── docs/
│   └── cases/                # Generated incident case files
│       ├── INC-xxxxxxx.json  # Machine-readable cases
│       └── INC-xxxxxxx.md    # Human-readable reports
├── policies/
│   └── action_policy.json    # Safety policy configuration
├── playbooks/
│   └── playbooks.json        # Response templates by incident type
├── src/
│   ├── schemas/
│   │   └── events.py         # Pydantic data models
│   ├── ingest/
│   │   └── generate_events.py # Synthetic event generator
│   ├── detect/
│   │   └── detectors.py      # Detection logic
│   ├── decide/
│   │   └── decision.py       # Decision engine
│   ├── respond/
│   │   └── executor.py       # Response executor with guardrails
│   ├── orchestrator/
│   │   └── run.py            # Main pipeline orchestrator
│   ├── logging/
│   │   ├── write_case_json.py # JSON case writer
│   │   └── write_case_md.py   # Markdown case writer
│   ├── api/
│   │   └── app.py            # FastAPI REST API
│   └── utils/
│       └── (utilities)       # Helper functions
├── templates/
│   └── case.md.j2            # Jinja2 template for Markdown reports
├── tests/
│   └── (test suite)          # Unit and integration tests
├── notebooks/
│   └── (analysis notebooks)  # Jupyter notebooks for analysis
├── .gitignore                # Git ignore rules
├── .env.example              # Environment variables template
├── requirements.txt          # Python dependencies
└── README.md                 # This file
```

## Data Models

### SecurityEvent

```python
class SecurityEvent(BaseModel):
    event_id: str              # Unique event identifier
    timestamp: str             # ISO 8601 timestamp
    source: str                # auth, email, endpoint, network, cloud
    event_type: str            # login_failure, login_success, url_clicked, malware_alert
    user: Optional[str]        # Associated user (if applicable)
    host: Optional[str]        # Associated host (if applicable)
    src_ip: Optional[str]      # Source IP address
    dst_ip: Optional[str]      # Destination IP address
    url: Optional[str]         # URL (for email/web events)
    severity_hint: Optional[str] # Source-provided severity (low/medium/high/critical)
    metadata: Dict[str, Any]   # Additional event-specific data
```

### Incident

```python
class Incident(BaseModel):
    incident_id: str           # Unique incident identifier
    created_at: str            # Creation timestamp
    title: str                 # Human-readable title
    classification: str        # brute_force, phishing_click, malware, exfil_suspected, unknown
    severity: str              # low, medium, high, critical
    confidence: float          # 0-1 confidence score
    entities: Dict[str, List[str]]  # Affected entities (users, hosts, ips, urls)
    signals: List[str]         # Detection signals
    summary: str               # Incident summary
    recommended_actions: List[str]  # Recommended response actions
    approved_actions: List[str]      # Actions approved for execution
    executed_actions: List[str]     # Actions actually executed
    timeline: List[Dict[str, Any]]  # Chronological event and decision log
```

## Detection Layer

### Brute Force Detector

Identifies credential stuffing and brute force authentication attacks.

**Detection Logic:**
- Groups authentication events by (user, src_ip) pairs
- Counts failures and successes within time windows
- Triggers on:
  - 25+ failures from same user/IP
  - 10+ failures with at least 1 success (successful breach)

**Signals:**
- `high_failures`: Elevated failure count
- `success_after_failures`: Successful login following failures (indicates breach)

**Example:**
```python
detect_bruteforce(df) → [
    {
        "candidate_type": "brute_force",
        "key": "alice|203.0.113.55",
        "metrics": {"failures": 80, "successes": 1},
        "entities": {"users": ["alice"], "ips": ["203.0.113.55"], "hosts": [], "urls": []},
        "signals": ["high_failures", "success_after_failures"]
    }
]
```

### Phishing Click Detector

Identifies when users click suspicious URLs in emails.

**Detection Logic:**
- Monitors email events for URL clicks
- Extracts user and URL information
- Triggers on any URL click event

**Signals:**
- `user_clicked_url`: User clicked a URL in an email

**Example:**
```python
detect_phishing_click(df) → [
    {
        "candidate_type": "phishing_click",
        "key": "bob|http://secure-paypal-login-update.com",
        "metrics": {},
        "entities": {"users": ["bob"], "ips": [], "hosts": [], "urls": ["http://secure-paypal-login-update.com"]},
        "signals": ["user_clicked_url"]
    }
]
```

### Malware Alert Detector

Processes endpoint malware alerts from EDR systems.

**Detection Logic:**
- Monitors endpoint events for malware_alert type
- Considers severity hints from the source
- Extracts host and user information

**Signals:**
- `endpoint_malware_alert`: EDR detected malware

**Example:**
```python
detect_malware_alert(df) → [
    {
        "candidate_type": "malware",
        "key": "wkst-02|carol",
        "metrics": {"severity_hint": "high"},
        "entities": {"users": ["carol"], "ips": [], "hosts": ["wkst-02"], "urls": []},
        "signals": ["endpoint_malware_alert"]
    }
]
```

## Decision Engine

### Classification Rules

The decision engine converts detection candidates into classified incidents using deterministic rules.

#### Severity Assignment

| Incident Type | Condition | Severity | Confidence |
|--------------|-----------|----------|------------|
| Brute Force | Success after failures | High | 0.9 |
| Brute Force | 50+ failures | High | 0.85 |
| Brute Force | Otherwise | Medium | 0.75 |
| Phishing Click | High/Critical hint | High | 0.85 |
| Malware | High/Critical hint | High | 0.9 |
| Malware | Otherwise | Medium | 0.8 |

#### Confidence Scoring

Confidence scores reflect the certainty of the classification:
- **0.9+**: Very high confidence, multiple corroborating signals
- **0.8-0.9**: High confidence, strong indicators
- **0.7-0.8**: Medium confidence, moderate indicators
- **<0.7**: Low confidence, requires investigation

### Summary Generation

The system generates human-readable summaries:
```
"Detected brute_force based on signals: high_failures, success_after_failures."
```

### Timeline Tracking

Every incident maintains a chronological timeline:
1. **Candidate**: Original detection data
2. **Decision**: Severity and confidence assignment
3. **Plan**: Proposed action plan
4. **Response**: Executed and approved actions

## Response System

### Action Planning

Actions are planned based on incident classification using playbooks:

```json
{
  "brute_force": {
    "actions": [
      "create_ticket",
      "notify_security_channel",
      "recommend_password_reset",
      "recommend_block_ip",
      "generate_ir_playbook"
    ],
    "recommended_actions_text": [
      "Verify whether any successful authentication occurred after failures",
      "Enforce MFA and reset credentials for impacted accounts",
      "Apply rate limiting or IP blocking through approved channels",
      "Monitor for suspicious post-login activity"
    ]
  }
}
```

### Safety Filtering

Planned actions are filtered against the safety policy:
1. Check if action is in `allowed_actions` list
2. Determine if action requires approval
3. Remove any forbidden actions

### Execution Logic

```python
for action in plan:
    if action.requires_approval:
        if approvals.get(action):
            execute(action)
            audit_log(action, "approved_and_executed")
        else:
            audit_log(action, "pending_approval")
    else:
        execute(action)
        audit_log(action, "executed")
```

### Simulated Actions

Since this is a demonstration system, actions are simulated:

- **create_ticket**: Generates a ticket ID (e.g., TCK-INC-1234567)
- **notify_security_channel**: Logs notification to security-alerts channel
- **enrich_ioc_offline**: Performs offline IOC enrichment
- **request_user_confirmation**: Logs user confirmation request
- **recommend_***: Generates recommendation documents
- **generate_ir_playbook**: Creates incident response playbook

In production, these would integrate with:
- Ticketing systems (Jira, ServiceNow)
- Communication platforms (Slack, Microsoft Teams)
- SIEM platforms (Splunk, Elastic)
- EDR systems (CrowdStrike, SentinelOne)
- IAM systems (Okta, Azure AD)

## Audit & Compliance

### Audit Log Format

Every action is logged to `data/processed/audit.jsonl`:

```json
{
  "timestamp": "2024-01-15T10:30:00Z",
  "incident_id": "INC-1234567",
  "action": "create_ticket",
  "status": "executed",
  "details": {
    "ticket_id": "TCK-INC-1234567"
  }
}
```

### Audit Log Fields

- **timestamp**: When the action was executed
- **incident_id**: Associated incident identifier
- **action**: Action name
- **status**: executed, pending_approval, skipped_unknown
- **details**: Action-specific metadata

### Compliance Features

1. **Immutable Logs**: Audit logs are append-only
2. **Full Traceability**: Every decision is recorded
3. **Chain of Custody**: Timeline preserves event sequence
4. **Evidence Preservation**: Original events linked to incidents
5. **Review Ready**: Human-readable reports for auditors

## Usage

### Generate Synthetic Events

```bash
python src/ingest/generate_events.py
```

This creates `data/raw/events.jsonl` with synthetic security telemetry including:
- 500 normal authentication events
- 80 brute force failures + 1 success
- 1 phishing click
- 1 malware alert

### Run the Orchestrator

```bash
python -m src.orchestrator.run
```

This executes the full pipeline:
1. Loads events from `data/raw/events.jsonl`
2. Runs all detectors
3. Decides on each candidate
4. Plans and executes responses
5. Writes case files to `docs/cases/`
6. Logs actions to `data/processed/audit.jsonl`

### View Generated Cases

```bash
# List all cases
ls docs/cases/

# View a specific case (JSON)
cat docs/cases/INC-1234567.json

# View a specific case (Markdown)
cat docs/cases/INC-1234567.md
```

### Start the API Server

```bash
python -m uvicorn src.api.app:app --reload --port 8000
```

The API will be available at `http://localhost:8000`

## API Documentation

### Endpoints

#### POST /analyze

Analyze a batch of security events and return detected incidents.

**Request Body:**
```json
{
  "events": [
    {
      "event_id": "EVT-00001",
      "timestamp": "2024-01-15T10:00:00Z",
      "source": "auth",
      "event_type": "login_failure",
      "user": "alice",
      "host": "idp-01",
      "src_ip": "203.0.113.55",
      "metadata": {}
    }
  ]
}
```

**Response:**
```json
{
  "candidate_count": 1,
  "incidents": [
    {
      "incident_id": "INC-1234567",
      "created_at": "2024-01-15T10:30:00Z",
      "title": "Brute Force / Credential Stuffing",
      "classification": "brute_force",
      "severity": "high",
      "confidence": 0.9,
      "entities": {
        "users": ["alice"],
        "ips": ["203.0.113.55"],
        "hosts": [],
        "urls": []
      },
      "signals": ["high_failures", "success_after_failures"],
      "summary": "Detected brute_force based on signals: high_failures, success_after_failures.",
      "recommended_actions": [
        "Verify whether any successful authentication occurred after failures",
        "Enforce MFA and reset credentials for impacted accounts"
      ],
      "planned_actions": [
        {"action": "create_ticket", "requires_approval": false},
        {"action": "notify_security_channel", "requires_approval": false},
        {"action": "recommend_password_reset", "requires_approval": true}
      ]
    }
  ]
}
```

#### GET /docs

Interactive API documentation (Swagger UI) available at `http://localhost:8000/docs`

## Configuration

### Action Policy

Edit `policies/action_policy.json` to customize allowed actions:

```json
{
  "allowed_actions": [
    "create_ticket",
    "notify_security_channel",
    "enrich_ioc_offline",
    "request_user_confirmation",
    "recommend_block_ip",
    "recommend_password_reset",
    "recommend_isolate_host",
    "generate_ir_playbook"
  ],
  "requires_approval": [
    "recommend_block_ip",
    "recommend_password_reset",
    "recommend_isolate_host"
  ],
  "forbidden_actions": [
    "delete_data",
    "run_remote_commands",
    "disable_accounts",
    "deploy_payloads",
    "scan_external_targets",
    "exfiltrate_data"
  ]
}
```

### Playbooks

Edit `playbooks/playbooks.json` to customize response templates:

```json
{
  "brute_force": {
    "title": "Brute Force / Credential Stuffing",
    "actions": [
      "create_ticket",
      "notify_security_channel",
      "recommend_password_reset",
      "recommend_block_ip",
      "generate_ir_playbook"
    ],
    "recommended_actions_text": [
      "Verify whether any successful authentication occurred after failures",
      "Enforce MFA and reset credentials for impacted accounts",
      "Apply rate limiting or IP blocking through approved channels",
      "Monitor for suspicious post-login activity"
    ]
  }
}
```

### Detection Thresholds

Edit `src/detect/dectors.py` to adjust detection thresholds:

```python
# Brute force thresholds
suspicious = grp[(grp["failures"] >= 25) | ((grp["failures"] >= 10) & (grp["successes"] >= 1))]
```

## Extending the System

### Adding a New Detector

1. Create a new detector function in `src/detect/dectors.py`:

```python
def detect_data_exfiltration(df: pd.DataFrame) -> List[Dict[str, Any]]:
    out = []
    # Your detection logic here
    # Filter relevant events
    # Calculate metrics
    # Return candidate incidents
    return out
```

2. Add the detector to the orchestrator in `src/orchestrator/run.py`:

```python
from src.detect.detectors import detect_bruteforce, detect_phishing_click, detect_malware_alert, detect_data_exfiltration

candidates = []
candidates += detect_bruteforce(df)
candidates += detect_phishing_click(df)
candidates += detect_malware_alert(df)
candidates += detect_data_exfiltration(df)  # Add new detector
```

3. Add playbook entry in `playbooks/playbooks.json`:

```json
{
  "data_exfiltration": {
    "title": "Data Exfiltration Attempt",
    "actions": ["create_ticket", "notify_security_channel", "generate_ir_playbook"],
    "recommended_actions_text": [
      "Identify data source and destination",
      "Block egress if confirmed",
      "Preserve network flow logs",
      "Notify data owner"
    ]
  }
}
```

### Adding a New Action

1. Add action to `policies/action_policy.json`:

```json
{
  "allowed_actions": [
    "create_ticket",
    "notify_security_channel",
    "your_new_action"
  ]
}
```

2. Implement action logic in `src/respond/executor.py`:

```python
elif a == "your_new_action":
    audit_log({
        "incident_id": incident["incident_id"],
        "action": a,
        "status": "executed",
        "details": {"result": "action_completed"}
    })
    executed.append(a)
```

### Integrating Real Telemetry

Replace the synthetic event generator with real connectors:

```python
# Example: SIEM connector
def ingest_from_siem(siem_url: str, api_key: str):
    response = requests.get(f"{siem_url}/api/events", headers={"Authorization": api_key})
    events = response.json()
    # Process and save to data/raw/events.jsonl
```

## Testing

### Unit Tests

```bash
python -m pytest tests/
```

### Integration Tests

```bash
python -m pytest tests/integration/
```

### Manual Testing

1. Generate events: `python src/ingest/generate_events.py`
2. Run orchestrator: `python -m src.orchestrator.run`
3. Verify case files in `docs/cases/`
4. Check audit log in `data/processed/audit.jsonl`
5. Test API: `curl -X POST http://localhost:8000/analyze -d @test_events.json`

## Limitations & Future Work

### Current Limitations

1. **Synthetic Data Only**: Currently uses generated events; needs real telemetry connectors
2. **Rule-Based Detection**: Deterministic rules may miss sophisticated attacks
3. **No ML Integration**: Optional ML/LLM integration not yet implemented
4. **Simulated Actions**: Actions are simulated, not integrated with real systems
5. **No Real-Time Processing**: Batch processing only, no streaming support
6. **Limited Detectors**: Only three detectors implemented (brute force, phishing, malware)

### Future Enhancements

1. **Real Telemetry Connectors**:
   - SIEM integration (Splunk, Elastic, Sumo Logic)
   - Cloud provider APIs (AWS CloudTrail, Azure AD, GCP Audit Logs)
   - EDR integration (CrowdStrike, SentinelOne, Carbon Black)
   - Email security (Microsoft Defender, Mimecast, Proofpoint)

2. **Advanced Detection**:
   - Machine learning models for anomaly detection
   - Behavioral analytics for user and entity behavior
   - Graph-based detection for lateral movement
   - Threat intelligence integration (IOC matching)

3. **LLM Integration**:
   - Enhanced incident summarization
   - Natural language query interface
   - Automated report generation
   - Explanation generation for decisions

4. **Real-Time Processing**:
   - Streaming event processing with Kafka
   - Real-time alerting and notification
   - WebSocket API for live updates
   - Time-windowed detection algorithms

5. **Response Automation**:
   - Integration with SOAR platforms
   - Automated playbook execution
   - Integration with ITSM systems
   - Automated containment actions

6. **Visualization**:
   - Dashboard for incident overview
   - Timeline visualization
   - Entity relationship graphs
   - Trend analysis and metrics

## License

This project is for educational and portfolio demonstration purposes. Please ensure compliance with your organization's security policies before deploying in production environments.

## Contributing

Contributions are welcome! Please follow these guidelines:
1. Fork the repository
2. Create a feature branch
3. Make your changes with tests
4. Submit a pull request

## Support

For questions or issues, please open an issue on the GitHub repository.

## Acknowledgments

This project demonstrates best practices for:
- Safe-by-design autonomous systems
- Security automation with guardrails
- Audit and compliance requirements
- Human-in-the-loop workflows



