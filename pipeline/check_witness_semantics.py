#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

HDR_RE = re.compile(r"nrComp\s*=\s*(\d+)\s*,\s*nrOfClocks\s*=\s*(\d+)\s*,\s*LL\s*=\s*(\d+)\s*,\s*k\s*=\s*(\d+)")
LINE_RE = re.compile(
    r"^\s*(\d+)\s*:\s*\(\s*([^,]+)\s*,\s*\(([^)]*)\)\s*,\s*\(([^)]*)\)\s*,\s*\(([^)]*)\)\s*,\s*([^\)]+)\)\s*$"
)


def _to_float(s: str) -> float:
    s = s.strip()
    if "/" in s and all(p.strip().lstrip("-").isdigit() for p in s.split("/", 1)):
        a, b = s.split("/", 1)
        try:
            return float(int(a) / int(b))
        except Exception:
            return float("nan")
    try:
        return float(s)
    except Exception:
        return float("nan")


def _to_int_list(s: str) -> List[int]:
    s = s.strip()
    if not s:
        return []
    out: List[int] = []
    for p in [x.strip() for x in s.split(",") if x.strip()]:
        try:
            out.append(int(p))
        except Exception:
            out.append(0)
    return out


@dataclass
class WitStep:
    depth: int
    delta: float
    actions: List[int]


@dataclass
class WitTrace:
    nr_comp: int
    nr_clocks: int
    k: int
    steps: List[WitStep]


def parse_wit(path: Path) -> Optional[WitTrace]:
    text = path.read_text(encoding="utf-8", errors="replace")
    m = HDR_RE.search(text)
    if not m:
        return None
    steps: List[WitStep] = []
    for ln in text.splitlines():
        mm = LINE_RE.match(ln)
        if not mm:
            continue
        steps.append(WitStep(depth=int(mm.group(1)), delta=_to_float(mm.group(2)), actions=_to_int_list(mm.group(3))))
    if not steps:
        return None
    return WitTrace(nr_comp=int(m.group(1)), nr_clocks=int(m.group(2)), k=int(m.group(4)), steps=steps)


def infer_engine(path: Path) -> str:
    parts = path.parts
    if "runs" in parts:
        i = parts.index("runs")
        if i + 1 < len(parts):
            return parts[i + 1]
    return "unknown"


def audit_trace(trace: WitTrace, engine: str) -> dict:
    action_steps = 0
    time_steps = 0
    empty_steps = 0
    max_active_components = 0
    max_distinct_nonzero = 0
    violations = 0
    first_violation_depth = ""
    first_violation_actions = ""

    for st in trace.steps:
        nz = [a for a in st.actions if a != 0]
        active_components = len(nz)
        distinct_nonzero = len(set(nz))
        max_active_components = max(max_active_components, active_components)
        max_distinct_nonzero = max(max_distinct_nonzero, distinct_nonzero)

        if active_components == 0:
            if st.delta > 1e-12:
                time_steps += 1
            else:
                empty_steps += 1
        else:
            action_steps += 1

        # Expected semantics:
        # - TA: one global action label per discrete step (possibly shared by many components)
        # - TIIS: one global action label per discrete step (possibly co-executed)
        # - TIS: joint vector may contain multiple distinct local actions
        if engine in {"ta", "tiis"} and distinct_nonzero > 1:
            violations += 1
            if first_violation_depth == "":
                first_violation_depth = str(st.depth)
                first_violation_actions = ",".join(str(a) for a in st.actions)

    ok = violations == 0
    return {
        "engine": engine,
        "nr_comp": trace.nr_comp,
        "nr_clocks": trace.nr_clocks,
        "k": trace.k,
        "steps_total": len(trace.steps),
        "action_steps": action_steps,
        "time_steps": time_steps,
        "empty_steps": empty_steps,
        "max_active_components": max_active_components,
        "max_distinct_nonzero_actions": max_distinct_nonzero,
        "violations_global_action_semantics": violations,
        "ok": int(ok),
        "first_violation_depth": first_violation_depth,
        "first_violation_actions": first_violation_actions,
    }


def write_csv(path: Path, rows: List[dict], fieldnames: List[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow(r)


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit witness files against engine-specific action semantics.")
    ap.add_argument("--exp-root", required=True, help="Path to experiments/<exp>")
    ap.add_argument("--fail-on-violations", action="store_true")
    args = ap.parse_args()

    exp_root = Path(args.exp_root).resolve()
    runs_root = exp_root / "runs"
    if not runs_root.exists():
        raise SystemExit(f"Missing runs directory: {runs_root}")

    rows: List[dict] = []
    for wit in sorted(runs_root.glob("*/*/*/*/*.wit")):
        engine = infer_engine(wit)
        trace = parse_wit(wit)
        if trace is None:
            rows.append({
                "engine": engine,
                "path": str(wit),
                "ok": 0,
                "parse_error": 1,
            })
            continue
        r = audit_trace(trace, engine)
        parts = wit.parts
        i = parts.index("runs")
        proto, variant, attack = parts[i+2], parts[i+3], parts[i+4]
        r.update({"protocol": proto, "variant": variant, "attack": attack, "path": str(wit), "parse_error": 0})
        rows.append(r)

    if not rows:
        print("No witness files found.")
        return 0

    detailed_cols = [
        "engine", "protocol", "variant", "attack", "path", "parse_error", "ok",
        "nr_comp", "nr_clocks", "k", "steps_total", "action_steps", "time_steps", "empty_steps",
        "max_active_components", "max_distinct_nonzero_actions", "violations_global_action_semantics",
        "first_violation_depth", "first_violation_actions",
    ]
    for r in rows:
        for c in detailed_cols:
            r.setdefault(c, "")
    results_dir = exp_root / "results"
    write_csv(results_dir / "witness_semantics.csv", rows, detailed_cols)

    summary = {}
    for r in rows:
        eng = r["engine"]
        s = summary.setdefault(eng, {"engine": eng, "files": 0, "parse_errors": 0, "files_with_violations": 0, "total_violations": 0, "max_active_components": 0, "max_distinct_nonzero_actions": 0})
        s["files"] += 1
        s["parse_errors"] += int(r.get("parse_error", 0) or 0)
        s["files_with_violations"] += 1 if int(r.get("violations_global_action_semantics", 0) or 0) > 0 else 0
        s["total_violations"] += int(r.get("violations_global_action_semantics", 0) or 0)
        try:
            s["max_active_components"] = max(s["max_active_components"], int(r.get("max_active_components", 0) or 0))
            s["max_distinct_nonzero_actions"] = max(s["max_distinct_nonzero_actions"], int(r.get("max_distinct_nonzero_actions", 0) or 0))
        except Exception:
            pass
    summary_rows = list(summary.values())
    write_csv(results_dir / "witness_semantics_summary.csv", summary_rows, [
        "engine", "files", "parse_errors", "files_with_violations", "total_violations",
        "max_active_components", "max_distinct_nonzero_actions",
    ])

    bad = [r for r in rows if int(r.get("parse_error", 0) or 0) > 0 or int(r.get("violations_global_action_semantics", 0) or 0) > 0]
    print(f"Audited {len(rows)} witness file(s). Detailed CSV: {results_dir / 'witness_semantics.csv'}")
    print(f"Summary CSV: {results_dir / 'witness_semantics_summary.csv'}")
    if bad:
        print("\nFlagged files:")
        for r in bad[:20]:
            print(f"- {r.get('engine')} {r.get('protocol')}/{r.get('variant')}/{r.get('attack')}: parse_error={r.get('parse_error')} violations={r.get('violations_global_action_semantics','')} first_depth={r.get('first_violation_depth','')}")
        if len(bad) > 20:
            print(f"... and {len(bad)-20} more")
    if args.fail_on_violations and bad:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
