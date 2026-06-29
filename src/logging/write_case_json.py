import json
from pathlib import Path

def write_case(incident: dict, out_path: Path):
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(incident, indent=2), encoding="utf-8")
