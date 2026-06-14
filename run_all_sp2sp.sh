#!/bin/bash
# ============================================================
# SSTIS + TIS experiments for MobInfoSec SP2SP (d3-5-1__L7)
# Run from SSTIS/ repo root on macOS (arm64 / Apple Silicon)
# Requires: tools/smtreach4tis, z3 in PATH, Python 3.10+
# ============================================================
set -euo pipefail
REPO="$(cd "$(dirname "$0")" && pwd)"
cd "$REPO"

PROTO="sp2sp"
VARIANT="d3-5-1__L7"
EXP="experiments/sstis_sp2sp"
KMAX=20
JOBS=4

echo "=== Step 1–4: Python pipeline (protoc → nta → tis → efo) ==="

# Step 1: protoc
mkdir -p "$EXP/build/protoc/$PROTO"
python3 tools/ab_to_protoc_fixed.py \
  "benchmarks/$PROTO/sp2sp.ab" \
  --interpretations "benchmarks/$PROTO/sp2sp.json" \
  --k 2 --delays "1:3;2:5;3:1" \
  --ticket-lifetimes "RND_A:7;RND_B:7" \
  --output "$EXP/build/protoc/$PROTO/$VARIANT.protoc"

# Step 2a: NTA split-step (SSTIS)
mkdir -p "$EXP/build/nta/$PROTO"
python3 tools/protoc_to_nta_real_delay.py \
  "$EXP/build/protoc/$PROTO/$VARIANT.protoc" \
  --out "$EXP/build/nta/$PROTO/$VARIANT.nta" \
  --delay-model intransit --delay-attack-branches

# Step 2b: NTA legacy (TIS)
mkdir -p "$EXP/build/nta_legacy/$PROTO"
python3 tools/protoc_to_nta_real_delay.py \
  "$EXP/build/protoc/$PROTO/$VARIANT.protoc" \
  --out "$EXP/build/nta_legacy/$PROTO/$VARIANT.nta" \
  --delay-model legacy

# Step 3a: SSTIS .tis via Algorithm 1
mkdir -p "$EXP/build/sstis/$PROTO"
python3 tools/nta_to_tis.py \
  "$EXP/build/nta/$PROTO/$VARIANT.nta" \
  --out "$EXP/build/sstis/$PROTO/$VARIANT.nta" --mode sstis

# Step 3b: TIS .tis via Algorithm 1
mkdir -p "$EXP/build/tis/$PROTO"
python3 tools/nta_to_tis.py \
  "$EXP/build/nta_legacy/$PROTO/$VARIANT.nta" \
  --out "$EXP/build/tis/$PROTO/$VARIANT.nta" --mode tis_legacy

# Step 4: EFO formulas
mkdir -p "$EXP/build/formulas/$PROTO/$VARIANT/per_attack"
python3 tools/gen_ef_formulas.py \
  "$EXP/build/nta/$PROTO/$VARIANT.nta" \
  -p "$EXP/build/protoc/$PROTO/$VARIANT.protoc" \
  -o "$EXP/build/formulas/$PROTO/$VARIANT/all_form.efo" \
  --include-run-comments

# Split per-attack
python3 - "$EXP/build/formulas/$PROTO/$VARIANT" << 'PY'
import sys, re
from pathlib import Path
d = Path(sys.argv[1])
content = (d / "all_form.efo").read_text()
blocks = re.findall(r'(EF\([^)]+\))\nend\s+#\s+run=(\w+)\s+name=([^\s\[]+)', content)
for formula, run_id, name in blocks:
    (d / "per_attack" / f"{name}_{run_id}.efo").write_text(f"{formula}\n")
print(f"  {len(blocks)} formulas split")
PY

echo ""
echo "=== Step 5: Running smtreach4tis (SSTIS + TIS) ==="

EFO_DIR="$EXP/build/formulas/$PROTO/$VARIANT/per_attack"

run_one() {
  local ENGINE="$1" TISFILE="$2" EFO="$3"
  local ATK; ATK="$(basename "$EFO" .efo)"
  local OUT="$EXP/runs/$ENGINE/$PROTO/$VARIANT/$ATK"
  mkdir -p "$OUT"
  local BASE="${PROTO}_${VARIANT}_${ATK}_${ENGINE}"

  python3 tools/run_smtreach_and_witness_fixed.py \
    --engine "$ENGINE" \
    --smtreach tools/smtreach4tis \
    --z3 z3 \
    --gen_wit tools/gen_wit_z3.py \
    --tis "$TISFILE" \
    --efo "$EFO" \
    --out_dir "$OUT" \
    --model_base "$BASE" \
    --k-min 0 --k-step 2 --k "$KMAX" \
    2>&1 | tail -3
}

export -f run_one
export EXP PROTO VARIANT KMAX

for EFO in "$EFO_DIR"/*.efo; do
  run_one sstis "$EXP/build/sstis/$PROTO/$VARIANT.tis" "$EFO" &
  run_one tis   "$EXP/build/tis/$PROTO/$VARIANT.tis"   "$EFO" &
  # Simple job control: wait every JOBS*2 background processes
done
wait

echo ""
echo "=== Step 6: Summarise results ==="
python3 - "$EXP" << 'PY'
import sys, re, csv
from pathlib import Path

exp = Path(sys.argv[1])
rows = []
for log in sorted(exp.glob("runs/*/*/*/*/*.dat")):
    if "total" not in log.name:
        continue
    parts = log.parts
    engine = parts[-5]; proto = parts[-4]; variant = parts[-3]; atk = parts[-2]
    lines = [l for l in log.read_text(errors='replace').splitlines()
             if l.strip() and not l.startswith('#')]
    if not lines:
        continue
    fields = lines[-1].split()
    k_last = int(fields[0]) if fields else 0
    t = float(fields[1]) if len(fields) > 1 else 0.0
    # Determine status from .wit files
    has_wit = any(exp.glob(f"runs/{engine}/{proto}/{variant}/{atk}/*.wit"))
    rows.append({"engine": engine, "protocol": proto, "variant": variant,
                 "attack": atk, "status": "sat" if has_wit else "unsat",
                 "k_last": k_last, "time_s": t})

(exp / "results").mkdir(exist_ok=True)
out = exp / "results" / "summary.csv"
if rows:
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader(); w.writerows(rows)
    # Print table
    print(f"\n{'Engine':<8} {'Attack':<42} {'Status':<8} {'k':>4} {'Time':>8}")
    print("-" * 76)
    for r in rows:
        print(f"{r['engine']:<8} {r['attack']:<42} {r['status']:<8} "
              f"{r['k_last']:>4} {r['time_s']:>7.2f}s")
    print(f"\nWrote {len(rows)} rows → {out}")
else:
    print("No .dat files found — check runs/ directory")
PY
