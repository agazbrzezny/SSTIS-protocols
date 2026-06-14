#!/usr/bin/env python3
"""expctl.py — end-to-end experiment pipeline.

It orchestrates a reproducible pipeline over benchmarks/ using the tools/ folder.

Directory layout created under experiments/<EXP>/:
  config.yaml
  meta/protocols.json
  meta/variants/<proto>.jsonl
  build/protoc/<proto>/<variant>.protoc
  build/nta/<proto>/<variant>.nta
  build/tis/<proto>/<variant>.tis    (TIS legacy)
  build/sstis/<proto>/<variant>.tis   (SSTIS split-step)
  build/formulas/<proto>/<variant>/all_form.efo
  build/formulas/<proto>/<variant>/per_attack/<attack>.efo
  runs/<engine>/<proto>/<variant>/<attack>/...
  results/raw.jsonl
  results/summary_security.csv
  results/summary_perf.csv

Notes
-----
* Variant generation is *representative* (not full Cartesian):
  - delays are generated from a small set of profiles (balanced, inc/dec, spikes, alternating)
  - lifetimes are derived from delays using "slack" levels:
        S = sum(delays)
        L = min(Lmax, S + slack)
    where Lmax = min(25, k_factor*steps)

* Ticket lifetimes: by default all detected ticket variables (Ta,Tb,Tb2,...) get the same L.
  You can later add per-protocol overrides if needed.

* SMT-BMC is executed via run_smtreach_and_witness.py for engines: tis, sstis.
* Both use smtreach4tis; SSTIS uses split-step .tis (intransit NTA topology),
*   TIS uses legacy .tis (single-transition-per-step NTA topology).
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

try:
    import yaml  # type: ignore
except Exception:  # pragma: no cover
    yaml = None


# -------------------------
# Helpers / parsing
# -------------------------

STEP_NUM_RE = re.compile(r"^\s*(\d+)\.")
TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
TICKET_RE_OV = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)#\d+\b")
NAME_RE = re.compile(r"\bname=([A-Za-z0-9_.-]+)")

STALE_RE = re.compile(r"stale\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:#\d+)?\s*\)")
SID_RE = re.compile(r"\[sid=(\d+)\]")

# Clock mentions inside time constraints, e.g. "c - c[Nb#1] <= 5" or "reset c[Ta]".
CLOCK_BASE_RE = re.compile(r"c\[\s*([A-Za-z_][A-Za-z0-9_]*)")


def safe_id(s: str) -> str:
    s = s.strip()
    s = re.sub(r"\s+", "_", s)
    s = re.sub(r"[^A-Za-z0-9_.-]+", "_", s)
    return s.strip("_")


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def parse_steps_from_ab(ab_path: Path) -> int:
    """Return number of protocol steps.

    Supports two formats:
      - numbered lines: "1. A -> B : ..." (steps = max number)
      - unnumbered lines: "A -> B : ..." (steps = count of message lines)
    """
    lines = [ln.strip() for ln in read_text(ab_path).splitlines()]
    lines = [ln for ln in lines if ln and not ln.startswith("//") and not ln.startswith("#")]

    nums = []
    for ln in lines:
        m = STEP_NUM_RE.match(ln)
        if m:
            nums.append(int(m.group(1)))

    if nums:
        return max(nums)

    # fallback: count lines that look like messages
    msg_lines = [ln for ln in lines if "->" in ln]
    return len(msg_lines)


def find_interpretations_json(proto_dir: Path) -> Optional[Path]:
    """Pick the best interpretations JSON file in a benchmark directory."""
    jsons = sorted([p for p in proto_dir.glob("*.json") if p.is_file()])
    if not jsons:
        return None

    # Prefer names containing 'attacks' and then 'extended'
    def score(p: Path) -> Tuple[int, int, int]:
        name = p.name.lower()
        return (
            1 if "attacks" in name else 0,
            1 if "extended" in name else 0,
            1 if "timed" in name else 0,
        )

    jsons.sort(key=score, reverse=True)
    return jsons[0]


def find_ab_file(proto_dir: Path) -> Optional[Path]:
    abs_ = sorted([p for p in proto_dir.glob("*.ab") if p.is_file()])
    if not abs_:
        return None
    # If multiple, prefer ones containing 'timed'
    abs_.sort(key=lambda p: ("timed" in p.name.lower(), len(p.name)), reverse=True)
    return abs_[0]


def load_runs(json_path: Path) -> List[Dict[str, Any]]:
    obj = json.loads(read_text(json_path))
    # Accept both bare list  [{...}, ...]
    # and wrapped format     {"runs": [{...}, ...]}
    if isinstance(obj, list):
        return obj
    runs = obj.get("runs")
    if not isinstance(runs, list):
        raise ValueError(f"JSON {json_path} has no 'runs' list and is not a bare list")
    return runs


def max_sid_from_runs(runs: List[Dict[str, Any]]) -> int:
    m = 1
    for r in runs:
        for ov in r.get("overrides", []) or []:
            if isinstance(ov, dict) and "sid" in ov:
                try:
                    m = max(m, int(ov["sid"]))
                except Exception:
                    pass
    return m


def _vars_from_ab_semantic(ab_path: Path) -> set[str]:
    """Extract variable-like base names from an .ab file using protocol syntax cues.

    We intentionally DO NOT scan the whole file token-by-token because .ab files often
    contain headings / notes (e.g., 'Notes', 'Timed') that would be misclassified as
    variables by naive tokenization.

    We extract tokens only from:
      - message payloads in {...} blocks,
      - encrypted payloads in <...> blocks,
      - generator fields G=... (both protocol and executions sections).
    """
    raw = read_text(ab_path)
    # Drop '#' comments (used heavily in benchmark notes).
    raw = "\n".join(line.split("#", 1)[0] for line in raw.splitlines())

    bases: set[str] = set()

    # 1) Tokens inside { ... }
    for block in re.findall(r"\{([^}]*)\}", raw):
        for tok in TOKEN_RE.findall(block):
            bases.add(tok)

    # 2) Tokens inside < ... >
    for block in re.findall(r"<([^>]*)>", raw):
        # Normalize separators to commas/spaces
        norm = block.replace("|", ",").replace(";", ",")
        for tok in TOKEN_RE.findall(norm):
            bases.add(tok)

    # 3) Generator fields: G=Ta, G=NbP#1, etc.
    for m in re.finditer(r"\bG\s*=\s*([A-Za-z][A-Za-z0-9_]*)(?:#\d+)?\b", raw):
        bases.add(m.group(1))

    # Keep only plausible protocol vars: start with T or N
    return {b for b in bases if b and b[0] in ("T", "N")}

def ticket_vars_from_ab(ab_path: Path) -> List[str]:
    # Heuristic (Mirek-mode): timed tickets start with 'T' (Ta, Tb, Tb2, ...).
    # Extract only from protocol syntax to avoid picking up headings like 'Timed'.
    bases = _vars_from_ab_semantic(ab_path)
    tickets = sorted({t for t in bases if t.startswith("T") and len(t) >= 2})
    # Exclude common false positives if they ever appear inside syntax blocks.
    tickets = [t for t in tickets if t not in {"Timed", "Time", "Ticket"}]
    return tickets

def session_vars_from_ab(ab_path: Path) -> List[str]:
    """Heuristic (Mirek-mode): nonces/session vars start with 'N' (Na, Nb, NbP, ...).

    We extract only from protocol syntax to avoid picking up headings like 'Notes'.
    """
    bases = _vars_from_ab_semantic(ab_path)
    nonces = sorted({t for t in bases if t.startswith("N") and len(t) >= 2})
    nonces = [n for n in nonces if n not in {"Notes", "Note"}]
    return nonces

def ticket_vars_from_runs(runs: List[Dict[str, Any]]) -> List[str]:
    tickets: set[str] = set()
    for r in runs:
        for ov in r.get("overrides", []) or []:
            if isinstance(ov, dict):
                L = ov.get("L")
                if isinstance(L, str):
                    for m in TICKET_RE_OV.finditer(L):
                        t = m.group(1)
                        if t.startswith("T") and len(t) >= 2:
                            tickets.add(t)
    return sorted(tickets)


def session_vars_from_runs(runs: List[Dict[str, Any]]) -> List[str]:
    """Extract nonce-like bases from overrides (message L/G fields containing X#sid)."""
    bases: set[str] = set()
    for r in runs:
        for ov in r.get("overrides", []) or []:
            if not isinstance(ov, dict):
                continue
            for key in ("L", "G"):
                val = ov.get(key)
                if isinstance(val, str):
                    for m in TICKET_RE_OV.finditer(val):
                        b = m.group(1)
                        if b.startswith("N") and len(b) >= 2:
                            bases.add(b)
            tc = ov.get("tc_extra")
            if isinstance(tc, str):
                for mm in STALE_RE.finditer(tc):
                    b = mm.group(1)
                    if b.startswith("N") and len(b) >= 2:
                        bases.add(b)
    return sorted(bases)


def lifetime_vars_from_tc_extra(runs: List[Dict[str, Any]], *, exclude: Optional[set[str]] = None) -> List[str]:
    """Extract bases X from tc_extra strings like stale(X#k).

    In Mirek-mode we typically exclude nonce-like bases (session vars) from lifetimes.
    """
    bases: set[str] = set()
    for r in runs:
        for ov in r.get("overrides", []) or []:
            if not isinstance(ov, dict):
                continue
            tc = ov.get("tc_extra")
            if isinstance(tc, str):
                for mm in STALE_RE.finditer(tc):
                    b = mm.group(1)
                    if exclude and b in exclude:
                        continue
                    bases.add(b)
    return sorted(bases)


def sanitize_tc_extra_mirek(tc_extra: str, session_vars: set[str]) -> Tuple[str, int]:
    """Remove time-based checks for session vars (nonces) from tc_extra.

    Removes atoms that:
      * are stale(Nx...) for Nx in session_vars
      * mention clocks of session vars, e.g. c[Nb#1], reset c[Na]
    Returns (new_tc_extra, removed_count).
    """
    if not tc_extra or not isinstance(tc_extra, str):
        return "", 0
    parts = [p.strip() for p in tc_extra.split(",") if p.strip()]
    kept: List[str] = []
    removed = 0
    for p in parts:
        m = STALE_RE.search(p)
        if m:
            b = m.group(1)
            if b in session_vars:
                removed += 1
                continue
        if "c[" in p or "reset" in p:
            mm = CLOCK_BASE_RE.search(p)
            if mm and mm.group(1) in session_vars:
                removed += 1
                continue
        kept.append(p)
    return ", ".join(kept), removed


def sanitize_tc_atoms_mirek(tc: str, session_vars: set[str]) -> Tuple[str, int]:
    """Remove time-constraint atoms referring to session vars from a `tc=` field.

    The `tc` field is a comma-separated list of raw atoms, e.g.
      c - c[Ta#1] <= 20, c - c[NbP#1] <= 12

    In Mirek-mode, nonces should not be guarded by clocks; such atoms are removed.
    """
    if not tc or not isinstance(tc, str) or tc.strip() in {"-", ""}:
        return tc or "-", 0
    parts = [p.strip() for p in tc.split(",") if p.strip()]
    kept: List[str] = []
    removed = 0
    for p in parts:
        if "c[" in p or "reset" in p:
            mm = CLOCK_BASE_RE.search(p)
            if mm and mm.group(1) in session_vars:
                removed += 1
                continue
        kept.append(p)
    return ", ".join(kept) if kept else "-", removed




def _cfg_proto_list(cfg: Dict[str, Any], key: str) -> set[str]:
    vals = cfg.get(key, [])
    if isinstance(vals, str):
        vals = [vals]
    if not isinstance(vals, list):
        return set()
    return {safe_id(str(v)) for v in vals if str(v).strip()}


def timed_session_vars_for_protocol(cfg: Dict[str, Any], proto_id: str) -> set[str]:
    raw = cfg.get("timed_session_vars", {})
    if not isinstance(raw, dict):
        return set()
    vals = raw.get(proto_id, [])
    if isinstance(vals, str):
        vals = [vals]
    if not isinstance(vals, list):
        return set()
    return {str(v).strip() for v in vals if str(v).strip()}


def force_refresh_for_protocol(cfg: Dict[str, Any], proto_id: str) -> bool:
    return safe_id(proto_id) in _cfg_proto_list(cfg, "force_refresh_protocols")


def effective_var_sets(p: "ProtocolMeta", cfg: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    timed_session = timed_session_vars_for_protocol(cfg, p.proto_id)
    session = sorted(set(p.session_vars or []) - timed_session)
    tickets = sorted(set(p.ticket_vars or []) | timed_session)
    return session, tickets


def effective_lifetimes_for_variant(p: "ProtocolMeta", v: "Variant", cfg: Dict[str, Any]) -> Dict[str, int]:
    _session, tickets = effective_var_sets(p, cfg)
    lifetimes = dict(v.lifetimes or {})
    if lifetimes:
        default_L = max(int(x) for x in lifetimes.values())
    else:
        default_L = max(1, min(int(cfg.get("lifetime_cap", 25)), sum(v.delays) + 1))
    for t in tickets:
        lifetimes.setdefault(t, int(default_L))
    return lifetimes


def ensure_mirek_interpretations(exp_root: Path, p: ProtocolMeta, cfg: Dict[str, Any]) -> Path:
    """Create a sanitized interpretations JSON for Mirek-mode.

    We remove any time constraints that reference session vars (nonces), both from:
      * overrides[*].tc (raw atoms)
      * overrides[*].tc_extra (stale(...) macros + raw atoms)

    This prevents ab_to_protoc_fixed.py from demanding lifetimes for nonces and keeps
    the semantics aligned with Chapter-7 style (tickets timed, nonces untimed).
    """
    if not p.interpretations:
        raise RuntimeError(f"Missing interpretations for {p.proto_id}")

    if not bool(cfg.get("mirek_mode", True)):
        return Path(p.interpretations)

    session_vars_eff, _ticket_vars_eff = effective_var_sets(p, cfg)
    session_set = set(session_vars_eff)
    if not session_set:
        return Path(p.interpretations)

    out_dir = exp_root / "meta" / "interpretations"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{p.proto_id}__mirek.json"

    src = Path(p.interpretations)
    obj = json.loads(read_text(src))
    runs = obj.get("runs", [])
    removed = 0

    for r in runs if isinstance(runs, list) else []:
        if not isinstance(r, dict):
            continue
        ovs = r.get("overrides") or []
        if not isinstance(ovs, list):
            continue
        for ov in ovs:
            if not isinstance(ov, dict):
                continue
            if "tc" in ov and isinstance(ov.get("tc"), str):
                new_tc, rm = sanitize_tc_atoms_mirek(str(ov.get("tc")), session_set)
                if rm:
                    removed += rm
                    ov["tc"] = new_tc
            if "tc_extra" in ov and isinstance(ov.get("tc_extra"), str):
                new_ex, rm = sanitize_tc_extra_mirek(str(ov.get("tc_extra")), session_set)
                if rm:
                    removed += rm
                    ov["tc_extra"] = new_ex

    # Write sanitized JSON and a tiny report for debugging.
    out_path.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / f"{p.proto_id}__mirek.report.txt").write_text(
        f"source={src}\nremoved_atoms={removed}\nsession_vars={sorted(session_set)}\n",
        encoding="utf-8",
    )
    return out_path


def validate_interpretations(exp_root: Path, p: ProtocolMeta, cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Validate interpretations JSON with a focus on Mirek-mode semantics.

    We treat variables in `p.session_vars` (typically N*) as **nonces/session values**.
    In Mirek-mode, they are *untimed*; therefore interpretations must not:
      * include stale(Nx#k) for Nx in session_vars
      * include any clock constraints referencing session vars, e.g. c - c[Nx#k] <= ...

    We also warn when stale(X#k) references a base X that is neither a ticket var nor
    a session var, as that will typically lead to missing lifetime configuration.

    Outputs:
      experiments/<exp>/meta/interpretations/<proto>__validate.(txt|json)
    """

    out_dir = exp_root / "meta" / "interpretations"
    out_dir.mkdir(parents=True, exist_ok=True)

    out_json = out_dir / f"{p.proto_id}__validate.json"
    out_txt = out_dir / f"{p.proto_id}__validate.txt"

    src = Path(p.interpretations) if p.interpretations else None
    if not src or not src.exists():
        summary = {
            "proto_id": p.proto_id,
            "status": "missing",
            "message": "interpretations JSON not found",
        }
        out_json.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        out_txt.write_text("interpretations missing\n", encoding="utf-8")
        return summary

    obj = json.loads(read_text(src))
    runs = obj.get("runs", [])

    session_vars_eff, ticket_vars_eff = effective_var_sets(p, cfg)
    session_set = set(session_vars_eff)
    ticket_set = set(ticket_vars_eff)

    issues: List[Dict[str, Any]] = []
    counts = {
        "nonce_stale": 0,
        "nonce_clock": 0,
        "unknown_stale": 0,
        "total_overrides": 0,
        "issues_kept": 0,
    }

    def add_issue(*, run_id: str, run_name: str, sid: Any, field: str, atom: str, kind: str) -> None:
        counts[kind] += 1
        if len(issues) < 200:
            issues.append(
                {
                    "run": run_id,
                    "name": run_name,
                    "sid": sid,
                    "field": field,
                    "kind": kind,
                    "atom": atom,
                }
            )
            counts["issues_kept"] = len(issues)

    if isinstance(runs, list):
        for r in runs:
            if not isinstance(r, dict):
                continue
            run_id = str(r.get("id", ""))
            run_name = str(r.get("name", ""))
            sid = r.get("sid")
            ovs = r.get("overrides") or []
            if not isinstance(ovs, list):
                continue
            for ov in ovs:
                if not isinstance(ov, dict):
                    continue
                counts["total_overrides"] += 1

                # tc_extra: comma-separated atoms, may include stale(...)
                tc_extra = ov.get("tc_extra")
                if isinstance(tc_extra, str) and tc_extra.strip() not in {"-", ""}:
                    for part in [pp.strip() for pp in tc_extra.split(",") if pp.strip()]:
                        m = STALE_RE.search(part)
                        if m:
                            base = m.group(1)
                            if base in session_set:
                                add_issue(run_id=run_id, run_name=run_name, sid=sid, field="tc_extra", atom=part, kind="nonce_stale")
                            elif base not in ticket_set and base not in session_set:
                                add_issue(run_id=run_id, run_name=run_name, sid=sid, field="tc_extra", atom=part, kind="unknown_stale")
                        if "c[" in part or "reset" in part:
                            mm = CLOCK_BASE_RE.search(part)
                            if mm and mm.group(1) in session_set:
                                add_issue(run_id=run_id, run_name=run_name, sid=sid, field="tc_extra", atom=part, kind="nonce_clock")

                # tc: raw atoms, comma-separated
                tc = ov.get("tc")
                if isinstance(tc, str) and tc.strip() not in {"-", ""}:
                    for part in [pp.strip() for pp in tc.split(",") if pp.strip()]:
                        if "c[" in part or "reset" in part:
                            mm = CLOCK_BASE_RE.search(part)
                            if mm and mm.group(1) in session_set:
                                add_issue(run_id=run_id, run_name=run_name, sid=sid, field="tc", atom=part, kind="nonce_clock")

    summary: Dict[str, Any] = {
        "proto_id": p.proto_id,
        "source": str(src),
        "mirek_mode": bool(cfg.get("mirek_mode", True)),
        "session_vars": sorted(session_set),
        "ticket_vars": sorted(ticket_set),
        "counts": counts,
        "issues": issues,
    }

    # Human-readable report
    lines: List[str] = []
    lines.append(f"protocol={p.proto_id}")
    lines.append(f"source={src}")
    lines.append(f"mirek_mode={summary['mirek_mode']}")
    lines.append(f"session_vars={sorted(session_set)}")
    lines.append(f"ticket_vars={sorted(ticket_set)}")
    lines.append("counts=" + json.dumps(counts, ensure_ascii=False))
    if counts["nonce_stale"] or counts["nonce_clock"] or counts["unknown_stale"]:
        lines.append("\nexamples (up to 200):")
        for it in issues:
            lines.append(
                f"- {it['kind']} run={it['run']} name={it['name']} sid={it['sid']} field={it['field']} atom={it['atom']}"
            )
    else:
        lines.append("\nOK: no issues found")

    out_json.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    out_txt.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary


def delay_profiles(K: int) -> List[List[int]]:
    """Representative delay vectors for K steps (values in 1..5)."""
    if K <= 0:
        return []

    profiles: List[List[int]] = []

    # constant
    for v in (1, 2, 3, 4, 5):
        profiles.append([v] * K)

    # inc/dec (linear-ish)
    if K == 1:
        profiles.append([3])
    else:
        inc = [int(round(1 + 4 * (i / (K - 1)))) for i in range(K)]
        dec = list(reversed(inc))
        profiles.append(inc)
        profiles.append(dec)

    # spikes
    if K >= 2:
        profiles.append([5] + [1] * (K - 1))
        profiles.append([1] * (K - 1) + [5])

        mid = K // 2
        tmp = [1] * K
        tmp[mid] = 5
        profiles.append(tmp)

    # alternating patterns
    profiles.append([1 if i % 2 == 0 else 5 for i in range(K)])
    profiles.append([2 if i % 2 == 0 else 4 for i in range(K)])

    # de-duplicate
    uniq: List[List[int]] = []
    seen = set()
    for p in profiles:
        t = tuple(p)
        if t not in seen:
            seen.add(t)
            uniq.append(p)
    return uniq


def delays_to_arg(delays: List[int]) -> str:
    return ";".join(f"{i+1}:{d}" for i, d in enumerate(delays))


def lifetimes_to_arg(lifetimes: Dict[str, int]) -> str:
    return ";".join(f"{k}:{v}" for k, v in sorted(lifetimes.items()))



def split_efo(all_efo: Path, out_dir: Path) -> int:
    """Split an .efo containing pairs of lines into per-attack files.

    Expected structure per formula:
        EF(pX)
        end  # run=... name=<attack_name> [sid=N] ...

    IMPORTANT: attack names may repeat across different sessions (sid).
    We therefore make filenames unique by appending _sid<sid>_<pX>.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    lines = read_text(all_efo).splitlines()
    if len(lines) % 2 != 0:
        lines = lines[:-1]

    written = 0
    for i in range(0, len(lines), 2):
        l1 = lines[i].rstrip("\n")
        l2 = lines[i + 1].rstrip("\n")

        # Extract pieces
        m_name = NAME_RE.search(l2)
        m_p = re.search(r"EF\(([^)]+)\)", l1)
        m_sid = SID_RE.search(l2)

        attack = m_name.group(1) if m_name else (m_p.group(1) if m_p else f"formula_{i//2}")
        pterm = m_p.group(1) if m_p else f"p{i//2}"
        sid = m_sid.group(1) if m_sid else "x"

        fname = safe_id(f"{attack}_sid{sid}_{pterm}") + ".efo"
        (out_dir / fname).write_text(l1 + "\n" + l2 + "\n", encoding="utf-8")
        written += 1

    return written




def progress(msg: str, cfg: Optional[Dict[str, Any]] = None) -> None:
    """Print short progress messages (always flushed).
    Controlled by cfg['progress'] (default: True)."""
    try:
        if cfg is None or bool(cfg.get("progress", True)):
            print(msg, flush=True)
    except Exception:
        # Never fail the pipeline due to logging.
        print(msg, flush=True)

def run_cmd(cmd: List[str], *, cwd: Optional[Path] = None, verbose: bool = True) -> None:
    if verbose:
        print("$", " ".join(cmd))
    p = subprocess.run(cmd, cwd=str(cwd) if cwd else None, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if p.returncode != 0:
        sys.stderr.write(p.stdout)
        raise RuntimeError(f"Command failed rc={p.returncode}: {' '.join(cmd)}")


# -------------------------
# Data structures
# -------------------------

@dataclass
class ProtocolMeta:
    proto_id: str
    bench_dir: str
    ab_file: Optional[str]
    interpretations: Optional[str]
    steps: int
    k_sessions: int
    ticket_vars: List[str]
    session_vars: List[str]


@dataclass
class Variant:
    variant_id: str
    delays: List[int]
    lifetimes: Dict[str, int]
    steps: int
    kmax: int


# -------------------------
# Experiment paths
# -------------------------

def repo_root_from_script() -> Path:
    return Path(__file__).resolve().parents[1]


def exp_dir(repo_root: Path, exp: str) -> Path:
    return repo_root / "experiments" / exp


def ensure_layout(exp_root: Path) -> None:
    for p in [
        exp_root / "meta",
        exp_root / "meta" / "variants",
        exp_root / "build" / "protoc",
        exp_root / "build" / "nta",
        exp_root / "build" / "tis",
        exp_root / "build" / "sstis",
        exp_root / "build" / "formulas",
        exp_root / "runs",
        exp_root / "results",
        exp_root / "logs",
    ]:
        p.mkdir(parents=True, exist_ok=True)


# -------------------------
# Config
# -------------------------

def default_config() -> Dict[str, Any]:
    return {
        "k_factor": 4,
        "lifetime_cap": 25,
        "slack_levels": [0, 1, 3, 5, 10],
        # BMC bounds control: some backends do not emit SMT for k=0.
        # We keep step=2 by default for compatibility with existing encodings.
        "bmc_k_min": 0,
        "bmc_k_step": 2,
        "engines": ["tis", "sstis"],
        "z3": "z3",
        # Platform-specific binaries/scripts can be overridden here.
        # Paths are interpreted relative to the repository root.
        "smtreach_tis":  "tools/smtreach4tis",
        "smtreach_sstis": "tools/smtreach4tis",
        "gen_wit_tis":  "tools/gen_wit_z3.py",
        "gen_wit_sstis": "tools/gen_wit_z3.py",
        "nta_to_tis":   "tools/nta_to_tis.py",
        "skip_existing": True,
        "variant_limit_per_protocol": 60,
        # If True, treat N* variables as session nonces (no lifetimes) and
        # automatically remove any stale()/clock-constraints referring to them
        # from interpretations JSON before calling ab_to_protoc_fixed.py.
        "mirek_mode": True,
        # Validate interpretations and write per-protocol reports under meta/interpretations/.
        "validate_interpretations": True,
        # If True, abort when Mirek-mode violations are found (instead of sanitizing).
        "validation_strict": False,
        # Protocol-specific override: variables listed here are treated as timed even if they
        # start with N and would normally be classified as session vars in Mirek-mode.
        # Example: {"andrew_secure_rpc_timed": ["NbP"]}.
        "timed_session_vars": {},
        # Protocols listed here always rebuild artifacts and rerun cases, regardless of skip_existing.
        "force_refresh_protocols": [],
    }


def load_config(exp_root: Path) -> Dict[str, Any]:
    cfg_path = exp_root / "config.yaml"
    cfg = default_config()
    if cfg_path.exists():
        if yaml is None:
            raise RuntimeError("PyYAML not available but config.yaml exists")
        loaded = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
        if not isinstance(loaded, dict):
            raise ValueError("config.yaml must be a mapping")
        cfg.update(loaded)
    else:
        if yaml is not None:
            cfg_path.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
        else:
            cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return cfg


# -------------------------
# Discovery
# -------------------------

def discover_protocols(repo_root: Path) -> List[ProtocolMeta]:
    bench_root = repo_root / "benchmarks"
    if not bench_root.exists():
        raise RuntimeError(f"benchmarks/ not found at {bench_root}")

    protos: List[ProtocolMeta] = []

    for d in sorted([p for p in bench_root.iterdir() if p.is_dir()]):
        if d.name == "__MACOSX":
            continue
        if d.name.startswith("."):
            continue
        proto_id = safe_id(d.name)

        ab = find_ab_file(d)
        js = find_interpretations_json(d)

        if ab is None or js is None:
            # keep it, but mark as incomplete
            steps = parse_steps_from_ab(ab) if ab else 0
            protos.append(
                ProtocolMeta(
                    proto_id=proto_id,
                    bench_dir=str(d),
                    ab_file=str(ab) if ab else None,
                    interpretations=str(js) if js else None,
                    steps=steps,
                    k_sessions=1,
                    ticket_vars=[],
                    session_vars=[],
                )
            )
            continue

        runs = load_runs(js)
        steps = parse_steps_from_ab(ab)
        k_sessions = max_sid_from_runs(runs)

        # In "Mirek" semantics we keep nonces/session-vars separate from timed tickets.
        # Heuristic: session vars start with N (Na, Nb, NbP, ...).
        session_set = set(session_vars_from_ab(ab))
        session_set.update(session_vars_from_runs(runs))

        # Timed ticket bases are needed by ab_to_protoc_fixed.py when interpretations use tc_extra like stale(Ta#k).
        # We therefore include:
        #  - ticket vars detected in overrides (L fields),
        #  - ticket-like vars detected in the .ab,
        #  - and bases extracted from tc_extra (stale(...)), but excluding session vars.
        tickets_set = set(ticket_vars_from_ab(ab))
        tickets_set.update(ticket_vars_from_runs(runs))
        tickets_set.update(lifetime_vars_from_tc_extra(runs, exclude=session_set))
        tickets_set.difference_update(session_set)
        tickets = sorted(tickets_set)
        session_vars = sorted(session_set)

        protos.append(
            ProtocolMeta(
                proto_id=proto_id,
                bench_dir=str(d),
                ab_file=str(ab),
                interpretations=str(js),
                steps=steps,
                k_sessions=k_sessions,
                ticket_vars=tickets,
                session_vars=session_vars,
            )
        )

    return protos


def write_protocols_meta(exp_root: Path, protos: List[ProtocolMeta]) -> Path:
    out = exp_root / "meta" / "protocols.json"
    data = [
        {
            "proto_id": p.proto_id,
            "bench_dir": p.bench_dir,
            "ab_file": p.ab_file,
            "interpretations": p.interpretations,
            "steps": p.steps,
            "k_sessions": p.k_sessions,
            "ticket_vars": p.ticket_vars,
            "session_vars": p.session_vars,
        }
        for p in protos
    ]
    out.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return out


def load_protocols_meta(exp_root: Path) -> List[ProtocolMeta]:
    p = exp_root / "meta" / "protocols.json"
    if not p.exists():
        raise RuntimeError("Missing meta/protocols.json; run 'discover' first")
    obj = json.loads(read_text(p))
    protos: List[ProtocolMeta] = []
    for it in obj:
        protos.append(
            ProtocolMeta(
                proto_id=it["proto_id"],
                bench_dir=it["bench_dir"],
                ab_file=it.get("ab_file"),
                interpretations=it.get("interpretations"),
                steps=int(it.get("steps", 0)),
                k_sessions=int(it.get("k_sessions", 1)),
                ticket_vars=list(it.get("ticket_vars", [])),
                session_vars=list(it.get("session_vars", [])),
            )
        )
    return protos


# -------------------------
# Variants
# -------------------------

def gen_variants_for_protocol(p: ProtocolMeta, cfg: Dict[str, Any]) -> List[Variant]:
    if not p.ab_file or not p.interpretations or p.steps <= 0:
        return []

    k_factor = int(cfg.get("k_factor", 4))
    lifetime_cap = int(cfg.get("lifetime_cap", 25))
    slack_levels = list(cfg.get("slack_levels", [0, 1, 3, 5, 10]))

    K = p.steps
    kmax = k_factor * K
    Lmax = min(lifetime_cap, kmax)

    variants: List[Variant] = []

    for dvec in delay_profiles(K):
        S = sum(dvec)
        if S > Lmax:
            continue

        # choose up to ~4 lifetime values per delay profile
        candidate_L = []
        for slack in slack_levels:
            L = min(Lmax, S + int(slack))
            if L >= S:
                candidate_L.append(L)
        # unique in order
        uniq_L: List[int] = []
        for L in candidate_L:
            if L not in uniq_L:
                uniq_L.append(L)

        # reduce if too many (keep tight-ish + max)
        if len(uniq_L) > 4:
            keep = [uniq_L[0]]
            for target in (S + 1, S + 3):
                for L in uniq_L:
                    if L >= target:
                        keep.append(L)
                        break
            keep.append(uniq_L[-1])
            tmp = []
            for L in keep:
                if L not in tmp:
                    tmp.append(L)
            uniq_L = tmp[:4]

        for L in uniq_L:
            lifetimes = {t: int(L) for t in p.ticket_vars}
            vid = f"d" + "-".join(map(str, dvec)) + f"__L{L}"
            variants.append(Variant(variant_id=vid, delays=dvec, lifetimes=lifetimes, steps=K, kmax=kmax))

    # De-duplicate variants by id
    seen = set()
    uniq: List[Variant] = []
    for v in variants:
        if v.variant_id not in seen:
            seen.add(v.variant_id)
            uniq.append(v)

    limit = int(cfg.get("variant_limit_per_protocol", 60))
    return uniq[:limit]


def write_variants(exp_root: Path, proto_id: str, variants: List[Variant]) -> Path:
    out = exp_root / "meta" / "variants" / f"{proto_id}.jsonl"
    with out.open("w", encoding="utf-8") as f:
        for v in variants:
            f.write(
                json.dumps(
                    {
                        "variant_id": v.variant_id,
                        "delays": v.delays,
                        "lifetimes": v.lifetimes,
                        "steps": v.steps,
                        "kmax": v.kmax,
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
    return out


def load_variants(exp_root: Path, proto_id: str) -> List[Variant]:
    p = exp_root / "meta" / "variants" / f"{proto_id}.jsonl"
    if not p.exists():
        return []
    variants: List[Variant] = []
    for ln in read_text(p).splitlines():
        if not ln.strip():
            continue
        it = json.loads(ln)
        variants.append(
            Variant(
                variant_id=it["variant_id"],
                delays=list(it["delays"]),
                lifetimes=dict(it.get("lifetimes", {})),
                steps=int(it.get("steps", 0)),
                kmax=int(it.get("kmax", 0)),
            )
        )
    return variants


# -------------------------
# Build artifacts
# -------------------------

def build_variant(repo_root: Path, exp_root: Path, p: ProtocolMeta, v: Variant, cfg: Dict[str, Any], verbose: bool = True) -> None:
    tools = repo_root / "tools"

    protoc_dir = exp_root / "build" / "protoc" / p.proto_id
    nta_dir = exp_root / "build" / "nta" / p.proto_id
    tis_dir = exp_root / "build" / "tis" / p.proto_id
    form_dir = exp_root / "build" / "formulas" / p.proto_id / v.variant_id
    per_attack_dir = form_dir / "per_attack"

    protoc_dir.mkdir(parents=True, exist_ok=True)
    nta_dir.mkdir(parents=True, exist_ok=True)
    tis_dir.mkdir(parents=True, exist_ok=True)
    form_dir.mkdir(parents=True, exist_ok=True)

    protoc_path = protoc_dir / f"{v.variant_id}.protoc"
    nta_path = nta_dir / f"{v.variant_id}.nta"
    tis_path = tis_dir / f"{v.variant_id}.tis"
    all_efo = form_dir / "all_form.efo"

    skip_existing = bool(cfg.get("skip_existing", True)) and (not force_refresh_for_protocol(cfg, p.proto_id))
    eff_session_vars, eff_ticket_vars = effective_var_sets(p, cfg)
    eff_lifetimes = effective_lifetimes_for_variant(p, v, cfg)

    # 1) protoc
    if (not skip_existing) or (not protoc_path.exists()):
        progress(f"[{p.proto_id}/{v.variant_id}] build: PROTOC (ab_to_protoc_fixed)", cfg)

        if not p.ab_file or not p.interpretations:
            raise RuntimeError(f"Missing ab/interpretations for {p.proto_id}")

        # Interpretations validation (once per protocol, cached by mtime).
        if bool(cfg.get("validate_interpretations", True)):
            rep = validate_interpretations(exp_root, p, cfg)
            if bool(cfg.get("validation_strict", False)) and bool(cfg.get("mirek_mode", True)):
                cnt = rep.get("counts", {}) if isinstance(rep, dict) else {}
                if (cnt.get("nonce_stale", 0) or cnt.get("nonce_clock", 0) or cnt.get("unknown_stale", 0)):
                    raise RuntimeError(
                        f"Interpretations violate Mirek-mode for {p.proto_id} (see meta/interpretations/{p.proto_id}__validate.txt). "
                        f"Set validation_strict: false to auto-sanitize, or fix the interpretations JSON."
                    )

        interp_path = ensure_mirek_interpretations(exp_root, p, cfg)

        cmd = [
            sys.executable,
            str(tools / "ab_to_protoc_fixed.py"),
            str(Path(p.ab_file)),
            "--interpretations",
            str(interp_path),
            "--k",
            str(p.k_sessions),
            "--delays",
            delays_to_arg(v.delays),
            "--output",
            str(protoc_path),
        ]
        if eff_session_vars:
            # Instantiate nonce/session vars per sid (e.g., NbP -> NbP#sid), excluding
            # protocol-specific timed-session overrides such as Andrew's NbP.
            cmd += ["--session-vars", ";".join(eff_session_vars)]
        if eff_ticket_vars:
            cmd += ["--ticket-lifetimes", lifetimes_to_arg(eff_lifetimes)]
        run_cmd(cmd, verbose=verbose)

    # 2) nta
    if (not skip_existing) or (not nta_path.exists()):
        progress(f"[{p.proto_id}/{v.variant_id}] build: NTA (protoc_to_nta_real_delay)", cfg)

        cmd = [
            sys.executable,
            str(tools / "protoc_to_nta_real_delay.py"),
            str(protoc_path),
            "--out",
            str(nta_path),
            "--delay-model",
            "intransit",
            "--delay-attack-branches",
        ]
        run_cmd(cmd, verbose=verbose)

    # 3) formulas (.efo)
    if (not skip_existing) or (not all_efo.exists()):
        progress(f"[{p.proto_id}/{v.variant_id}] build: EFO formulas (gen_ef_formulas)", cfg)

        cmd = [
            sys.executable,
            str(tools / "gen_ef_formulas.py"),
            str(nta_path),
            "-p",
            str(protoc_path),
            "-o",
            str(all_efo),
            "--include-run-comments",
        ]
        run_cmd(cmd, verbose=verbose)

    # 4) split formulas
    if (not skip_existing) or (not per_attack_dir.exists()) or (not any(per_attack_dir.glob("*.efo"))):
        progress(f"[{p.proto_id}/{v.variant_id}] build: split formulas (per_attack)", cfg)

        split_efo(all_efo, per_attack_dir)

    # 5) TIS (legacy, --delay-model legacy) and SSTIS (split-step, --delay-model intransit)
    #    Both use smtreach4tis via the .tis format produced by nta_to_tis.py.
    #    SSTIS: translate the split-step NTA (already built in step 2) with --mode sstis
    #    TIS legacy: rebuild with --delay-model legacy, then translate with --mode tis_legacy

    engines = list(cfg.get("engines", []))
    need_sstis    = "sstis" in engines
    need_tis      = "tis" in engines

    # SSTIS: split-step NTA → .tis (intransit topology)
    sstis_dir  = exp_root / "build" / "sstis" / p.proto_id
    sstis_path = sstis_dir / f"{v.variant_id}.tis"
    sstis_dir.mkdir(parents=True, exist_ok=True)

    if need_sstis and ((not skip_existing) or (not sstis_path.exists())):
        progress(f"[{p.proto_id}/{v.variant_id}] build: SSTIS (nta_to_tis --mode sstis)", cfg)
        nta_to_tis = str(tools / str(cfg.get("nta_to_tis", "nta_to_tis.py")))
        cmd = [sys.executable, nta_to_tis, str(nta_path), "--out", str(sstis_path), "--mode", "sstis"]
        run_cmd(cmd, verbose=verbose)

    # TIS legacy: rebuild NTA with legacy delay model, then translate
    nta_legacy_dir  = exp_root / "build" / "nta_legacy" / p.proto_id
    nta_legacy_path = nta_legacy_dir / f"{v.variant_id}.nta"
    tis_legacy_dir  = exp_root / "build" / "tis" / p.proto_id
    tis_legacy_path = tis_legacy_dir / f"{v.variant_id}.tis"
    nta_legacy_dir.mkdir(parents=True, exist_ok=True)

    if need_tis and ((not skip_existing) or (not tis_legacy_path.exists())):
        if (not skip_existing) or (not nta_legacy_path.exists()):
            progress(f"[{p.proto_id}/{v.variant_id}] build: NTA-legacy (protoc_to_nta_real_delay --legacy)", cfg)
            cmd = [
                sys.executable, str(tools / "protoc_to_nta_real_delay.py"),
                str(protoc_path), "--out", str(nta_legacy_path),
                "--delay-model", "legacy",
            ]
            run_cmd(cmd, verbose=verbose)
        progress(f"[{p.proto_id}/{v.variant_id}] build: TIS (nta_to_tis --mode tis_legacy)", cfg)
        nta_to_tis = str(tools / str(cfg.get("nta_to_tis", "nta_to_tis.py")))
        cmd = [sys.executable, nta_to_tis, str(nta_legacy_path), "--out", str(tis_legacy_path), "--mode", "tis_legacy"]
        run_cmd(cmd, verbose=verbose)


# -------------------------
# Run BMC
# -------------------------

def should_skip_run(run_dir: Path) -> bool:
    # Heuristic: if total.dat exists and has at least one measurement line, skip.
    dats = list(run_dir.glob("*_total.dat"))
    if not dats:
        return False
    try:
        lines = read_text(dats[0]).splitlines()
        return len([ln for ln in lines if ln.strip() and not ln.startswith("#")]) >= 2
    except Exception:
        return False



def run_case(
    repo_root: Path,
    exp_root: Path,
    p: ProtocolMeta,
    v: Variant,
    attack_efo: Path,
    engine: str,
    cfg: Dict[str, Any],
    verbose: bool = True,
) -> None:
    tools = repo_root / "tools"

    if engine == "sstis":
        model_path = exp_root / "build" / "sstis" / p.proto_id / f"{v.variant_id}.tis"
    elif engine == "tis":
        model_path = exp_root / "build" / "tis" / p.proto_id / f"{v.variant_id}.tis"
    else:
        raise ValueError(f"Unknown engine: {engine}  (supported: tis, sstis)")
    if not model_path.exists():
        raise RuntimeError(f"Missing model for engine={engine} {p.proto_id}/{v.variant_id}; run build first")

    out_dir = exp_root / "runs" / engine / p.proto_id / v.variant_id / attack_efo.stem
    out_dir.mkdir(parents=True, exist_ok=True)

    if bool(cfg.get("skip_existing", True)) and (not force_refresh_for_protocol(cfg, p.proto_id)) and should_skip_run(out_dir):
        return

    # Both TIS and SSTIS use smtreach4tis (same binary, different .tis topology)
    if engine == "sstis":
        smtreach = str((repo_root / str(cfg.get("smtreach_sstis", "tools/smtreach4tis"))).resolve())
        gen_wit  = str((repo_root / str(cfg.get("gen_wit_sstis",  "tools/gen_wit_z3.py"))).resolve())
    elif engine == "tis":
        smtreach = str((repo_root / str(cfg.get("smtreach_tis",  "tools/smtreach4tis"))).resolve())
        gen_wit  = str((repo_root / str(cfg.get("gen_wit_tis",   "tools/gen_wit_z3.py"))).resolve())
    else:
        raise ValueError(f"Unknown engine: {engine}")

    model_base = safe_id(f"{p.proto_id}_{v.variant_id}_{attack_efo.stem}_{engine}")

    cmd = [
        sys.executable,
        str(tools / "run_smtreach_and_witness_fixed.py"),
        "--engine",
        engine,
        "--smtreach",
        smtreach,
        "--z3",
        str(cfg.get("z3", "z3")),
        "--gen_wit",
        gen_wit,
        "--out_dir",
        str(out_dir),
        "--model_base",
        model_base,
        "--k-min",
        str(int(cfg.get("bmc_k_min", 0))),
        "--k-step",
        str(int(cfg.get("bmc_k_step", 2))),
        "--k",
        str(v.kmax),
        "--tis",
        str(model_path),
        "--efo",
        str(attack_efo),
    ]

    progress(f"[{engine}] {p.proto_id}/{v.variant_id} attack={attack_efo.stem}: start satisfiability checking (kmin={int(cfg.get('bmc_k_min',0))}, kstep={int(cfg.get('bmc_k_step',2))}, kmax={v.kmax})", cfg)
    run_cmd(cmd, cwd=out_dir, verbose=verbose)


# -------------------------
# Summarize
# -------------------------

def parse_dat_last(dat_path: Path) -> Tuple[Optional[int], Optional[float], Optional[float]]:
    # returns (k, time_s, mem_kb)
    lines = [ln.strip() for ln in read_text(dat_path).splitlines() if ln.strip() and not ln.startswith("#")]
    if len(lines) < 2:
        return None, None, None
    last = lines[-1].split()
    if len(last) < 3:
        return None, None, None
    try:
        return int(last[0]), float(last[1]), float(last[2])
    except Exception:
        return None, None, None


def summarize_runs(exp_root: Path) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []

    runs_root = exp_root / "runs"
    if not runs_root.exists():
        return records

    for engine_dir in sorted([p for p in runs_root.iterdir() if p.is_dir()]):
        engine = engine_dir.name
        for proto_dir in sorted([p for p in engine_dir.iterdir() if p.is_dir()]):
            proto_id = proto_dir.name
            for variant_dir in sorted([p for p in proto_dir.iterdir() if p.is_dir()]):
                variant_id = variant_dir.name
                for attack_dir in sorted([p for p in variant_dir.iterdir() if p.is_dir()]):
                    attack = attack_dir.name

                    total_dats = list(attack_dir.glob("*_total.dat"))
                    reach_dats = list(attack_dir.glob("*_bmc.dat"))
                    z3_dats = list(attack_dir.glob("*_z3.dat"))

                    if not total_dats:
                        continue

                    total_dat = total_dats[0]
                    k, t, m = parse_dat_last(total_dat)

                    # status
                    sat = any(attack_dir.glob("*.wit"))
                    status = "sat" if sat else "unsat"

                    kr, tr, mr = (None, None, None)
                    kz, tz, mz = (None, None, None)
                    if reach_dats:
                        kr, tr, mr = parse_dat_last(reach_dats[0])
                    if z3_dats:
                        kz, tz, mz = parse_dat_last(z3_dats[0])

                    records.append(
                        {
                            "engine": engine,
                            "protocol": proto_id,
                            "variant": variant_id,
                            "attack": attack,
                            "status": status,
                            "k_last": k,
                            "time_total_s": t,
                            "mem_total_kb": m,
                            "time_reach_s": tr,
                            "mem_reach_kb": mr,
                            "time_z3_s": tz,
                            "mem_z3_kb": mz,
                            "run_dir": str(attack_dir),
                        }
                    )

    return records


def write_results(exp_root: Path, records: List[Dict[str, Any]]) -> None:
    results_dir = exp_root / "results"
    results_dir.mkdir(parents=True, exist_ok=True)

    raw = results_dir / "raw.jsonl"
    with raw.open("w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    # summary_security.csv: per protocol x engine x variant: any_sat + count_sat
    sec_path = results_dir / "summary_security.csv"
    key = lambda r: (r["engine"], r["protocol"], r["variant"])
    agg: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for r in records:
        k0 = key(r)
        a = agg.setdefault(
            k0,
            {
                "engine": r["engine"],
                "protocol": r["protocol"],
                "variant": r["variant"],
                "attacks_total": 0,
                "attacks_sat": 0,
                "any_sat": 0,
            },
        )
        a["attacks_total"] += 1
        if r["status"] == "sat":
            a["attacks_sat"] += 1
            a["any_sat"] = 1

    with sec_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["engine", "protocol", "variant", "attacks_total", "attacks_sat", "any_sat"])
        w.writeheader()
        for _, row in sorted(agg.items()):
            w.writerow(row)

    # summary_perf.csv: per engine: median-ish not computed; provide per-case values for pivot
    perf_path = results_dir / "summary_perf.csv"
    fields = ["engine", "protocol", "variant", "attack", "status", "k_last", "time_total_s", "mem_total_kb", "time_reach_s", "time_z3_s"]
    with perf_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for r in records:
            w.writerow({k: r.get(k) for k in fields})


# -------------------------
# CLI
# -------------------------

def expand_engines(arg: Optional[str]) -> List[str]:
    """Expand engine arg to list. None → use config default (both tis and sstis)."""
    if arg is None:
        return []   # caller will use cfg["engines"]
    if arg in ("both", "all"):
        return ["tis", "sstis"]
    return [arg]


def main() -> int:
    ap = argparse.ArgumentParser(description="Experiment pipeline controller")
    ap.add_argument("--repo-root", default=None, help="Path to repo root (contains benchmarks/ and tools/)")

    sub = ap.add_subparsers(dest="cmd", required=True)

    p_dis = sub.add_parser("discover", help="Scan benchmarks/ and write meta/protocols.json")
    p_dis.add_argument("--exp", required=True, help="Experiment name")

    p_val = sub.add_parser("validate", help="Validate interpretations JSON (Mirek-mode checks)")
    p_val.add_argument("--exp", required=True)
    p_val.add_argument("--protocol", default=None, help="Only this protocol id")
    p_val.add_argument("--strict", action="store_true", help="Return non-zero if violations found")

    p_var = sub.add_parser("gen-variants", help="Generate timed variants for each protocol")
    p_var.add_argument("--exp", required=True)
    p_var.add_argument("--protocol", default=None, help="Only this protocol id")

    p_build = sub.add_parser("build", help="Build protoc/nta/tis/formulas for variants")
    p_build.add_argument("--exp", required=True)
    p_build.add_argument("--protocol", default=None)
    p_build.add_argument("--variant", default=None)
    p_build.add_argument("--limit", type=int, default=0, help="Stop after N variants (debug)")
    p_build.add_argument("--quiet", action="store_true")

    p_run = sub.add_parser("run", help="Run SMT-BMC for all (variant,attack,engine)")
    p_run.add_argument("--exp", required=True)
    p_run.add_argument("--engine", choices=["tis", "sstis"], default=None,
                        help="Engine to run (tis or sstis). Default: all engines in config.")
    p_run.add_argument("--protocol", default=None)
    p_run.add_argument("--variant", default=None)
    p_run.add_argument("--attack", default=None, help="Attack name (stem) filter")
    p_run.add_argument("--jobs", type=int, default=1)
    p_run.add_argument("--quiet", action="store_true")

    p_sum = sub.add_parser("summarize", help="Parse runs/* into results/*.csv and results/raw.jsonl")
    p_sum.add_argument("--exp", required=True)

    p_all = sub.add_parser("all", help="discover + gen-variants + build + run + summarize")
    p_all.add_argument("--exp", required=True)
    p_all.add_argument("--engine", choices=["tis", "sstis"], default=None,
                        help="Restrict to one engine (tis or sstis). Default: all engines in config.")
    p_all.add_argument("--protocol", default=None, help="Only this protocol id")
    p_all.add_argument("--variant", default=None, help="Only this variant id")
    p_all.add_argument("--attack", default=None, help="Attack name (stem) filter")
    p_all.add_argument("--jobs", type=int, default=1)

    args = ap.parse_args()

    repo_root = Path(args.repo_root).resolve() if args.repo_root else repo_root_from_script()
    exp_root = exp_dir(repo_root, args.exp)
    ensure_layout(exp_root)
    cfg = load_config(exp_root)

    if args.cmd == "discover":
        protos = discover_protocols(repo_root)
        out = write_protocols_meta(exp_root, protos)
        print(f"Wrote {out}")
        return 0

    if args.cmd == "validate":
        protos = load_protocols_meta(exp_root)
        any_viol = False
        for p in protos:
            if args.protocol and p.proto_id != args.protocol:
                continue
            rep = validate_interpretations(exp_root, p, cfg)
            cnt = rep.get("counts", {}) if isinstance(rep, dict) else {}
            viol = bool(cnt.get("nonce_stale", 0) or cnt.get("nonce_clock", 0) or cnt.get("unknown_stale", 0))
            any_viol = any_viol or viol
            status = "VIOLATIONS" if viol else "OK"
            print(f"{p.proto_id}: {status} (see meta/interpretations/{p.proto_id}__validate.txt)")
        if args.strict and any_viol:
            return 2
        return 0

    if args.cmd == "gen-variants":
        protos = load_protocols_meta(exp_root)
        for p in protos:
            if args.protocol and p.proto_id != args.protocol:
                continue
            vs = gen_variants_for_protocol(p, cfg)
            out = write_variants(exp_root, p.proto_id, vs)
            print(f"{p.proto_id}: {len(vs)} variants -> {out}")
        return 0

    if args.cmd == "build":
        protos = load_protocols_meta(exp_root)
        count = 0
        verbose = not args.quiet
        for p in protos:
            if args.protocol and p.proto_id != args.protocol:
                continue
            vs = load_variants(exp_root, p.proto_id)
            for v in vs:
                if args.variant and v.variant_id != args.variant:
                    continue
                if not p.ab_file or not p.interpretations:
                    print(f"SKIP {p.proto_id}: missing .ab or interpretations json", file=sys.stderr)
                    continue
                build_variant(repo_root, exp_root, p, v, cfg, verbose=verbose)
                count += 1
                if args.limit and count >= args.limit:
                    print(f"Stopped after --limit={args.limit}")
                    return 0
        print(f"DONE build: {count} variants")
        return 0

    if args.cmd == "run":
        protos = load_protocols_meta(exp_root)
        _eng = expand_engines(args.engine)
        engines = _eng if _eng else list(cfg.get("engines", ["tis", "sstis"]))
        jobs = max(1, int(args.jobs))
        verbose = not args.quiet

        tasks = []
        for p in protos:
            if args.protocol and p.proto_id != args.protocol:
                continue
            vs = load_variants(exp_root, p.proto_id)
            for v in vs:
                if args.variant and v.variant_id != args.variant:
                    continue
                per_attack_dir = exp_root / "build" / "formulas" / p.proto_id / v.variant_id / "per_attack"
                nta_path = exp_root / "build" / "nta" / p.proto_id / f"{v.variant_id}.nta"
                if not nta_path.exists() or not per_attack_dir.exists():
                    print(f"SKIP {p.proto_id}/{v.variant_id}: missing build artifacts", file=sys.stderr)
                    continue
                for efo in sorted(per_attack_dir.glob("*.efo")):
                    if args.attack and efo.stem != args.attack:
                        continue
                    for eng in engines:
                        tasks.append((p, v, efo, eng))

        if not tasks:
            print("No tasks to run.")
            return 0

        def _one(tup):
            p, v, efo, eng = tup
            run_case(repo_root, exp_root, p, v, efo, eng, cfg, verbose=verbose)

        if jobs == 1:
            for t in tasks:
                _one(t)
        else:
            with cf.ThreadPoolExecutor(max_workers=jobs) as ex:
                futs = [ex.submit(_one, t) for t in tasks]
                for fu in cf.as_completed(futs):
                    fu.result()

        print(f"DONE run: {len(tasks)} cases")
        return 0

    if args.cmd == "summarize":
        records = summarize_runs(exp_root)
        write_results(exp_root, records)
        print(f"DONE summarize: {len(records)} records")
        print(f"See: {exp_root / 'results'}")
        return 0

    if args.cmd == "all":
        # discover
        protos = discover_protocols(repo_root)
        write_protocols_meta(exp_root, protos)
        selected_protos = [p for p in protos if (not args.protocol or p.proto_id == args.protocol)]
        # variants
        for p in selected_protos:
            vs = gen_variants_for_protocol(p, cfg)
            write_variants(exp_root, p.proto_id, vs)
        # build
        for p in selected_protos:
            vs = load_variants(exp_root, p.proto_id)
            for v in vs:
                if args.variant and v.variant_id != args.variant:
                    continue
                if not p.ab_file or not p.interpretations:
                    continue
                build_variant(repo_root, exp_root, p, v, cfg, verbose=False)
        # run
        _eng = expand_engines(args.engine)
        engines = _eng if _eng else list(cfg.get("engines", ["tis", "sstis"]))
        tasks = []
        for p in selected_protos:
            vs = load_variants(exp_root, p.proto_id)
            for v in vs:
                if args.variant and v.variant_id != args.variant:
                    continue
                per_attack_dir = exp_root / "build" / "formulas" / p.proto_id / v.variant_id / "per_attack"
                nta_path = exp_root / "build" / "nta" / p.proto_id / f"{v.variant_id}.nta"
                if not nta_path.exists() or not per_attack_dir.exists():
                    continue
                for efo in sorted(per_attack_dir.glob("*.efo")):
                    if args.attack and efo.stem != args.attack:
                        continue
                    for eng in engines:
                        tasks.append((p, v, efo, eng))
        jobs = max(1, int(args.jobs))
        def _one(tup):
            p, v, efo, eng = tup
            run_case(repo_root, exp_root, p, v, efo, eng, cfg, verbose=False)
        if jobs == 1:
            for t in tasks:
                _one(t)
        else:
            with cf.ThreadPoolExecutor(max_workers=jobs) as ex:
                futs = [ex.submit(_one, t) for t in tasks]
                for fu in cf.as_completed(futs):
                    fu.result()
        # summarize
        records = summarize_runs(exp_root)
        write_results(exp_root, records)
        print(f"DONE all: {len(records)} records")
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
