from pathlib import Path
from jinja2 import Environment, FileSystemLoader

def write_case_md(incident: dict, out_path: Path):
    env = Environment(loader=FileSystemLoader("templates"))
    tpl = env.get_template("case.md.j2")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(tpl.render(inc=incident), encoding="utf-8")
