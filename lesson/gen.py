# /// script
# requires-python = ">=3.10"
# dependencies = ["pyyaml>=6"]
# ///
"""Генератор сценаріїв тестового заняття.

Читає шаблон lesson/network.yaml, підставляє {вирази від N} і пише:
  lesson/site/t/<id>/scenario.json  (публікується, без ключа)
  lesson/keys/<id>.json             (лише локально, у .gitignore)

Використання:
  uv run lesson/gen.py --id user7 --n 7
  uv run lesson/gen.py --roster roster.csv     (рядки: id,N)
"""
import argparse
import ast
import csv
import hashlib
import json
import operator
import re
import subprocess
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
EXPR = re.compile(r"\{([A-Z0-9_+\-*/%() ]+)\}")
OPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
}


def ev(expr: str, env: dict) -> int:
    """Лише цілочисельна арифметика над змінними шаблону (N тощо)."""
    def go(n):
        if isinstance(n, ast.Expression):
            return go(n.body)
        if isinstance(n, ast.Constant) and isinstance(n.value, int):
            return n.value
        if isinstance(n, ast.Name) and n.id in env:
            return env[n.id]
        if isinstance(n, ast.BinOp) and type(n.op) in OPS:
            return OPS[type(n.op)](go(n.left), go(n.right))
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Div):
            return go(n.left) // go(n.right)
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub):
            return -go(n.operand)
        raise ValueError(f"недопустимий вираз у шаблоні: {{{expr}}}")
    return go(ast.parse(expr.strip(), mode="eval"))


def sub_str(s: str, env: dict):
    m = EXPR.fullmatch(s)
    if m:  # увесь рядок є виразом: повертаємо число
        return ev(m.group(1), env)
    return EXPR.sub(lambda m: str(ev(m.group(1), env)), s)


def expand(obj, env):
    if isinstance(obj, str):
        return sub_str(obj, env)
    if isinstance(obj, list):
        return [expand(x, env) for x in obj]
    if isinstance(obj, dict):
        return {str(expand(k, env)): expand(v, env) for k, v in obj.items()}
    return obj


def load_files(scn: dict, env: dict):
    for node in scn["nodes"].values():
        for path, spec in (node.get("files") or {}).items():
            if isinstance(spec, dict) and "from" in spec:
                text = (HERE / "files" / spec["from"]).read_text(encoding="utf-8")
                node["files"][path] = EXPR.sub(lambda m: str(ev(m.group(1), env)), text)


def build(student: str, n: int, template: Path):
    tpl = yaml.safe_load(template.read_text(encoding="utf-8"))
    env = {"N": n}
    key = expand(tpl.pop("key", {}), env)
    scn = expand(tpl, env)
    load_files(scn, env)
    scn["student"] = student
    scn["seed"] = hashlib.sha256(f"{student}|{template.name}".encode()).hexdigest()[:16]
    # Порядок полів: службові нагорі, щоб файл було легше читати.
    order = ["schema", "title", "student", "seed", "start"]
    scn = {**{k: scn[k] for k in order if k in scn}, **{k: v for k, v in scn.items() if k not in order}}
    return scn, {"student": student, "N": n, "key": key}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--template", type=Path, default=HERE / "network.yaml")
    ap.add_argument("--id")
    ap.add_argument("--n", type=int)
    ap.add_argument("--roster", type=Path)
    ap.add_argument("--no-validate", action="store_true")
    a = ap.parse_args()
    pairs = []
    if a.roster:
        with a.roster.open(encoding="utf-8") as f:
            pairs = [(r[0].strip(), int(r[1])) for r in csv.reader(f) if r and not r[0].startswith("#")]
    elif a.id and a.n is not None:
        pairs = [(a.id, a.n)]
    else:
        ap.error("потрібні --id і --n або --roster")

    written = []
    for sid, n in pairs:
        if not re.fullmatch(r"[a-z0-9_-]+", sid):
            sys.exit(f"недопустимий id студента: {sid}")
        scn, key = build(sid, n, a.template)
        out = HERE / "site" / "t" / sid / "scenario.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(scn, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        kf = HERE / "keys" / f"{sid}.json"
        kf.parent.mkdir(parents=True, exist_ok=True)
        kf.write_text(json.dumps(key, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        written.append(str(out))
        print(f"{sid}: N={n} -> {out.relative_to(ROOT)}")
    if not a.no_validate:
        r = subprocess.run(["node", str(ROOT / "engine" / "validate.js"), *written])
        sys.exit(r.returncode)


if __name__ == "__main__":
    main()
