#!/usr/bin/env python3
"""Run SMT-BMC reachability and (optionally) witness generation.

Unified wrapper for TA / TIS / TIIS backends.

Backend expectations (compatible with current smtreach* tools):
  smtreach <model_base_without_ext> <formula_base_without_ext> <k>

The backend may either:
  1) write a file '*-k<k>.smt' or '*-k<k>.smt2' in out_dir, OR
  2) print SMT-LIB to stdout.

We never write non-SMT logs into .smt files.
"""

from __future__ import annotations

import argparse
import glob
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path


def _default_time_bin() -> str:
    env = os.environ.get("TIME_BIN")
    if env:
        return env
    if sys.platform == "darwin" and shutil.which("gtime"):
        return "gtime"
    return "/usr/bin/time"


def _parse_time_log(path: str) -> tuple[float, float]:
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return 0.0, 0.0
    for ln in reversed(lines):
        ln = ln.strip()
        if not ln:
            continue
        parts = ln.split()
        if len(parts) < 3:
            continue
        try:
            mem_kb = float(parts[0])
            user = float(parts[1])
            sys_ = float(parts[2])
            return mem_kb, (user + sys_)
        except ValueError:
            continue
    return 0.0, 0.0


def _run(cmd: list[str], cwd: str | None, capture: bool) -> tuple[int, str]:
    print("Running:", " ".join(cmd))
    if capture:
        p = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        return p.returncode, p.stdout
    p = subprocess.run(cmd, cwd=cwd)
    return p.returncode, ""


def _run_timed(cmd: list[str], cwd: str, time_bin: str, log_path: str, capture: bool) -> tuple[int, str, float, float]:
    t0 = time.perf_counter()
    wrapped = [time_bin, "-o", log_path, "-f", "%M %U %S"] + cmd
    try:
        rc, out = _run(wrapped, cwd=cwd, capture=capture)
        dt_wall = time.perf_counter() - t0
        mem_kb, cpu_s = _parse_time_log(log_path)
        if cpu_s <= 0.0:
            cpu_s = dt_wall
        return rc, out, cpu_s, mem_kb
    except Exception:
        t1 = time.perf_counter()
        rc, out = _run(cmd, cwd=cwd, capture=capture)
        dt = time.perf_counter() - t1
        try:
            Path(log_path).write_text("", encoding="utf-8")
        except Exception:
            pass
        return rc, out, dt, 0.0


def _strip_ext_if_present(path: str, exts: tuple[str, ...]) -> str:
    for ext in exts:
        if path.endswith(ext):
            return path[: -len(ext)]
    return path


def _ensure_abs_exec(p: str) -> str:
    if os.sep in p or (os.altsep and os.altsep in p):
        return os.path.abspath(p)
    found = shutil.which(p)
    return found if found else p


def _ensure_link_or_copy(src_path: str, dst_path: str) -> None:
    if os.path.exists(dst_path):
        return
    try:
        os.symlink(src_path, dst_path)
    except Exception:
        shutil.copy2(src_path, dst_path)


def _looks_like_smt(text: str) -> bool:
    if not text:
        return False
    return ("(set-logic" in text) or ("(declare" in text) or ("(assert" in text)


def _snapshot_smt_files(out_dir: str) -> dict[str, float]:
    snap: dict[str, float] = {}
    for ext in ("*.smt", "*.smt2"):
        for p in glob.glob(os.path.join(out_dir, ext)):
            try:
                snap[p] = os.path.getmtime(p)
            except OSError:
                continue
    return snap


def _pick_new_smt(out_dir: str, before: dict[str, float], k: int) -> str | None:
    candidates: list[str] = []
    for patt in (f"*-k{k}.smt", f"*-k{k}.smt2"):
        candidates += glob.glob(os.path.join(out_dir, patt))
    if candidates:
        candidates.sort(key=lambda p: os.path.getmtime(p), reverse=True)
        return candidates[0]

    after = _snapshot_smt_files(out_dir)
    new_or_changed: list[str] = []
    for p, mt in after.items():
        if (p not in before) or (mt > before.get(p, 0.0) + 1e-9):
            new_or_changed.append(p)
    if not new_or_changed:
        return None
    new_or_changed.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    return new_or_changed[0]


def _status_from_z3(out: str) -> str:
    first = (out.strip().splitlines()[:1] or [""])[0].strip()
    if first in {"sat", "unsat", "unknown"}:
        return first
    for ln in out.splitlines():
        ln = ln.strip()
        if ln in {"sat", "unsat", "unknown"}:
            return ln
    return "unknown"


def _safe_unlink(path: str) -> None:
    try:
        Path(path).unlink()
    except (FileNotFoundError, OSError):
        return


def _cleanup_case_temp(
    out_dir: str,
    run_base: str,
    local_model_base: str,
    local_efo_base: str,
    keep_witness: bool = True,
) -> None:
    """Remove bulky temporary files for one experiment case.

    Keeps only:
      - *_bmc.dat, *_z3.dat, *_total.dat
      - *.wit (when keep_witness=True)
    Removes:
      - generated .smt/.smt2
      - solver/stdout files (.out, .reach.stdout)
      - timing logs (.reach.time, .z3.time)
      - local model/efo copies or symlinks materialized in out_dir
    """
    patterns = [
        f"{run_base}-k*.smt",
        f"{run_base}-k*.smt2",
        f"{run_base}-k*.out",
        f"{run_base}-k*.reach.stdout",
        f"{run_base}-k*.reach.time",
        f"{run_base}-k*.z3.time",
        f"{run_base}-k*.lck",
    ]
    if not keep_witness:
        patterns.append(f"{run_base}-k*.wit")

    for patt in patterns:
        for p in glob.glob(os.path.join(out_dir, patt)):
            _safe_unlink(p)

    # Remove local materialized model/formula files.
    for ext in (".nta", ".tis", ".efo"):
        _safe_unlink(local_model_base + ext)
        _safe_unlink(local_efo_base + ext)


def _resolve_existing_model_path(arg_path: str) -> str:
    """Resolve exact model file preserving the requested extension when present.

    Priority:
      1) exact path if it exists,
      2) <base>.tis if requested path ended with .tis,
      3) <base>.nta if requested path ended with .nta,
      4) fallback base.tis, then base.nta.
    """
    exact = os.path.abspath(arg_path)
    if os.path.exists(exact):
        return exact

    wanted_ext = os.path.splitext(exact)[1].lower()
    base = _strip_ext_if_present(exact, (".tis", ".nta"))

    if wanted_ext == ".tis" and os.path.exists(base + ".tis"):
        return base + ".tis"
    if wanted_ext == ".nta" and os.path.exists(base + ".nta"):
        return base + ".nta"

    if os.path.exists(base + ".tis"):
        return base + ".tis"
    if os.path.exists(base + ".nta"):
        return base + ".nta"

    raise FileNotFoundError(f"Model file not found for --tis/--nta: {arg_path}")


def _resolve_existing_efo_path(arg_path: str) -> str:
    exact = os.path.abspath(arg_path)
    if os.path.exists(exact):
        return exact
    base = _strip_ext_if_present(exact, (".efo",))
    if os.path.exists(base + ".efo"):
        return base + ".efo"
    raise FileNotFoundError(f"Formula file not found for --efo: {arg_path}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--engine", default="tis", help="Engine tag used in output names (tis/tiis/ta).")
    ap.add_argument("--smtreach", required=True)
    ap.add_argument("--z3", default="z3")
    ap.add_argument("--gen_wit", required=True)
    ap.add_argument("--out_dir", required=True)
    ap.add_argument("--model_base", required=True, help="Base name for outputs (no extension).")
    ap.add_argument("--k", required=True, type=int, help="Max bound.")
    ap.add_argument("--tis", default=None, help="Path to .tis/.nta (backend expects base without ext).")
    ap.add_argument("--nta", default=None, help="Alias for --tis used by the TA backend.")
    ap.add_argument("--efo", required=True, help="Path to .efo (backend expects base without ext).")
    ap.add_argument("--k-min", type=int, default=0, help="Minimal bound to try (default: 0).")
    ap.add_argument("--k-step", type=int, default=2, help="Step for k (default: 2).")
    ap.add_argument("--quiet", action="store_true", help="Reduce console output.")
    ap.add_argument("--keep-temp", action="store_true", help="Keep temporary .smt/.out/.time files and local model/efo copies.")
    ap.add_argument("--rm-smt", action="store_true", help="Deprecated: cleanup now removes SMT files by default unless --keep-temp is set.")
    ap.add_argument("--rm-reach-stdout", action="store_true", help="Deprecated: cleanup now removes reach stdout by default unless --keep-temp is set.")
    args = ap.parse_args()

    out_dir = os.path.abspath(args.out_dir)
    os.makedirs(out_dir, exist_ok=True)

    model_arg_in = args.tis or args.nta
    if not model_arg_in:
        raise SystemExit("Provide --tis or --nta")

    source_model_file = _resolve_existing_model_path(model_arg_in)
    source_efo_file = _resolve_existing_efo_path(args.efo)

    source_model_base = os.path.splitext(os.path.basename(source_model_file))[0]
    source_efo_base = os.path.splitext(os.path.basename(source_efo_file))[0]

    attack = source_efo_base
    if source_efo_base.startswith(source_model_base + "-"):
        attack = source_efo_base[len(source_model_base) + 1 :]

    run_base = args.model_base
    tag = args.engine

    dat_reach = os.path.join(out_dir, f"{source_model_base}_{attack}_{tag}_bmc.dat")
    dat_z3 = os.path.join(out_dir, f"{source_model_base}_{attack}_{tag}_z3.dat")
    dat_total = os.path.join(out_dir, f"{source_model_base}_{attack}_{tag}_total.dat")
    for fp in (dat_reach, dat_z3, dat_total):
        if os.path.exists(fp):
            os.remove(fp)
        with open(fp, "w", encoding="utf-8") as f:
            f.write("# k | time(s) | mem(KB)\n")

    time_bin = _default_time_bin()
    smtreach_exec = _ensure_abs_exec(args.smtreach)
    z3_exec = _ensure_abs_exec(args.z3)
    gen_wit_exec = _ensure_abs_exec(args.gen_wit)

    # Create per-run local bases in out_dir so backend outputs are unique.
    # Current backends expect the model under <base>.nta even for TIS/TIIS,
    # therefore we always materialize a local .nta copy/symlink.
    local_model_base = os.path.join(out_dir, run_base)
    local_efo_base = os.path.join(out_dir, run_base + "__attack")
    _ensure_link_or_copy(source_model_file, local_model_base + ".nta")
    src_ext = os.path.splitext(source_model_file)[1]
    if src_ext and src_ext != ".nta":
        _ensure_link_or_copy(source_model_file, local_model_base + src_ext)
    _ensure_link_or_copy(source_efo_file, local_efo_base + ".efo")

    model_arg = local_model_base
    efo_arg = local_efo_base

    if not args.quiet:
        print(f"[{tag}] model={source_model_base} attack={attack} k=[{args.k_min}..{args.k}] step={args.k_step}")

    found_sat = False

    for k in range(int(args.k_min), int(args.k) + 1, int(args.k_step)):
        expected_smt = os.path.join(out_dir, f"{run_base}-k{k}.smt")
        expected_out = os.path.join(out_dir, f"{run_base}-k{k}.out")
        expected_wit = os.path.join(out_dir, f"{run_base}-k{k}.wit")
        reach_stdout = os.path.join(out_dir, f"{run_base}-k{k}.reach.stdout")

        if not args.quiet:
            print(f"  k={k}: smtreach...", end="", flush=True)

        before = _snapshot_smt_files(out_dir)
        reach_log = os.path.join(out_dir, f"{run_base}-k{k}.reach.time")
        cmd = [smtreach_exec, model_arg, efo_arg, str(k)]
        if not args.quiet:
            import shlex
            print(f"\n    CMD(smtreach): {shlex.join(cmd)}", flush=True)
        rc, out, t_reach, m_reach = _run_timed(cmd, cwd=out_dir, time_bin=time_bin, log_path=reach_log, capture=True)
        if out:
            Path(reach_stdout).write_text(out, encoding="utf-8", errors="replace")
            if args.rm_reach_stdout and not args.keep_temp:
                _safe_unlink(reach_stdout)
        if rc != 0:
            if not args.quiet:
                print(" ERROR")
            sys.stderr.write(out or "")
            return rc

        if _looks_like_smt(out) and (not os.path.exists(expected_smt)):
            Path(expected_smt).write_text(out, encoding="utf-8")
        if not os.path.exists(expected_smt):
            found = _pick_new_smt(out_dir, before, k)
            if found:
                os.replace(found, expected_smt)

        if not os.path.exists(expected_smt):
            print(f"expected_smt: {expected_smt}")
            if k == 0:
                if not args.quiet:
                    print(" no-smt (skip k=0)")
                with open(dat_reach, "a", encoding="utf-8") as f:
                    f.write(f"{k} {t_reach:.2f} {m_reach}\n")
                with open(dat_z3, "a", encoding="utf-8") as f:
                    f.write(f"{k} {0.0:.2f} {0.0}\n")
                with open(dat_total, "a", encoding="utf-8") as f:
                    f.write(f"{k} {t_reach:.2f} {m_reach}\n")
                continue

            if not args.quiet:
                print(" ERROR")
            sys.stderr.write(
                f"ERROR: smtreach produced no SMT file for k={k}.\n"
                f"Saved stdout to: {reach_stdout}\n"
                "Tip: ensure backend prints SMT-LIB to stdout or writes *-k<k>.smt/.smt2.\n"
            )
            return 2

        if not args.quiet:
            print(f" reach ok (t={t_reach:.2f}s, mem={m_reach:.0f}KB) → z3…", end="", flush=True)

        z3_log = os.path.join(out_dir, f"{run_base}-k{k}.z3.time")
        rc2, out2, t_z3, m_z3 = _run_timed([z3_exec, "-smt2", "-model", expected_smt], cwd=out_dir, time_bin=time_bin, log_path=z3_log, capture=True)
        Path(expected_out).write_text(out2, encoding="utf-8", errors="replace")

        status = _status_from_z3(out2)
        if not args.quiet:
            print(f" {status} (t={t_z3:.2f}s, mem={m_z3:.0f}KB)")

        t_total = float(t_reach) + float(t_z3)
        m_total = float(m_reach) + float(m_z3)
        with open(dat_reach, "a", encoding="utf-8") as f:
            f.write(f"{k} {t_reach:.2f} {m_reach}\n")
        with open(dat_z3, "a", encoding="utf-8") as f:
            f.write(f"{k} {t_z3:.2f} {m_z3}\n")
        with open(dat_total, "a", encoding="utf-8") as f:
            f.write(f"{k} {t_total:.2f} {m_total}\n")

        if rc2 != 0 and status == "unknown":
            return rc2

        if status == "unsat" and (args.rm_smt or not args.keep_temp):
            _safe_unlink(expected_smt)
        if status == "sat":
            p = subprocess.run(
                [sys.executable, gen_wit_exec, expected_out],
                cwd=out_dir,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            Path(expected_wit).write_text(p.stdout, encoding="utf-8", errors="replace")
            if not args.quiet:
                print(f"  ✓ SAT at k={k}. Witness: {os.path.basename(expected_wit)}")
            if args.rm_smt or not args.keep_temp:
                _safe_unlink(expected_smt)
            found_sat = True
            if not args.keep_temp:
                _cleanup_case_temp(
                    out_dir=out_dir,
                    run_base=run_base,
                    local_model_base=local_model_base,
                    local_efo_base=local_efo_base,
                    keep_witness=True,
                )
            break

    if not found_sat and not args.keep_temp:
        _cleanup_case_temp(
            out_dir=out_dir,
            run_base=run_base,
            local_model_base=local_model_base,
            local_efo_base=local_efo_base,
            keep_witness=False,
        )

    if not args.quiet and not found_sat:
        print(f"[{tag}] UNSAT up to k={args.k}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
