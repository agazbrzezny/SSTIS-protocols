#!/usr/bin/env python3
import argparse
import itertools
import subprocess
import sys
from pathlib import Path

# Protokół: 3 kroki
K_PROTO = 3
H = 10          # horyzont czasu = 12
LIFE_CAP = 25
LMAX_DEFAULT = min(LIFE_CAP, H)  # = 12


def clamp(x: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, x))


def unique_in_order(items):
    seen = set()
    out = []
    for it in items:
        if it not in seen:
            seen.add(it)
            out.append(it)
    return out


def lifetime_pairs_reasonable(d1: int, d2: int, d3: int, lmax: int, max_pairs: int = 8):
    """
    Kilka sensownych par (Ta, Tb) zamiast pełnej siatki.
    Skala czasu: S = d1 + d2 + d3.
    Warunek: Tb >= d1.
    """
    if lmax < d1:
        return []

    S = d1 + d2 + d3

    a1 = clamp(S - 1, 1, lmax)
    a2 = clamp(S,     1, lmax)
    a3 = clamp(S + 1, 1, lmax)

    def tb(x: int) -> int:
        return clamp(x, d1, lmax)

    candidates = [
        # tight wokół S
        (a1, tb(S - 1)),
        (a2, tb(S)),
        (a3, tb(S + 1)),

        # ekstremy/asymetrie (ale nadal będą filtrowane dalej warunkiem S<=Ta i S<=Tb)
        (1, lmax),
        (lmax, d1),

        # "∞" w ramach horyzontu
        (lmax, lmax),

        # jednostronnie "∞"
        (a2, lmax),
        (lmax, tb(S)),
    ]

    pairs = unique_in_order(candidates)
    pairs = [(ta, tbv) for (ta, tbv) in pairs if 1 <= ta <= lmax and d1 <= tbv <= lmax]
    return pairs[:max_pairs]


def main() -> int:
    ap = argparse.ArgumentParser(
        description=(
            f"Generator .protoc dla K=3: H=12, Lmax={LMAX_DEFAULT}. "
            "Filtry: (1) d1+d2+d3 <= sum-delay-max (domyślnie 12), "
            "(2) d1+d2+d3 <= Ta oraz <= Tb (domyślnie ON)."
        )
    )
    ap.add_argument("--script", default="../../tools/ab_to_protoc_fixed.py",
                    help="Ścieżka do ab_to_protoc_fixed.py")
    ap.add_argument("--ab", default="nspkt.ab",
                    help="Ścieżka do pliku .ab")
    ap.add_argument("--interpretations", default="nspkt_attacks_extended.json",
                    help="Ścieżka do interpretations .json")
    ap.add_argument("--outdir", default="nspkt",
                    help="Katalog na pliki .protoc")
    ap.add_argument("--prefix", default="nspkt",
                    help="Prefix nazwy pliku wyjściowego")

    ap.add_argument("--delays-min", type=int, default=1)
    ap.add_argument("--delays-max", type=int, default=3)

    ap.add_argument("--lmax", type=int, default=LMAX_DEFAULT,
                    help=f"Maks. lifetime do testów (domyślnie {LMAX_DEFAULT} = min(25, 4*K)).")
    ap.add_argument("--max-pairs", type=int, default=8,
                    help="Maks. liczba par (Ta,Tb) na jedną trójkę delayów w trybie rozsądnym.")
    ap.add_argument("--full-lifetimes", action="store_true",
                    help="Brute-force: Ta=1..Lmax i Tb=d1..Lmax (zamiast rozsądnych punktów).")

    # Filtr 1: suma delayów
    ap.add_argument("--sum-delay-max", type=int, default=H,
                    help=f"Pomijaj trójki z d1+d2+d3 > sum-delay-max (domyślnie {H}).")
    ap.add_argument("--no-sum-filter", action="store_true",
                    help="Wyłącz filtr sumy delayów.")

    # Filtr 2: wymagaj sensu względem lifetime
    ap.add_argument("--require-sum-leq-lifetimes", action="store_true", default=True,
                    help="Domyślnie ON: wymagaj d1+d2+d3 <= Ta i <= Tb.")
    ap.add_argument("--no-lifetime-sum-filter", action="store_true",
                    help="Wyłącz warunek d1+d2+d3 <= Ta i <= Tb.")

    ap.add_argument("--skip-existing", action="store_true",
                    help="Pomiń, jeśli plik wyjściowy już istnieje.")
    ap.add_argument("--dry-run", action="store_true",
                    help="Nie uruchamiaj, tylko wypisz polecenia.")
    ap.add_argument("--limit", type=int, default=0,
                    help="Jeśli >0, przerwij po tylu uruchomieniach (debug).")

    args = ap.parse_args()

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    # twardo trzymamy się horyzontu H=12 dla lifetimes
    lmax = min(args.lmax, LIFE_CAP, H)
    sum_delay_max = int(args.sum_delay_max)

    total = 0
    skipped = 0
    filtered_delay_triples = 0
    filtered_by_lifetime = 0

    delays_range = range(args.delays_min, args.delays_max + 1)

    for d1, d2, d3 in itertools.product(delays_range, repeat=3):
        S = d1 + d2 + d3

        # FILTR 1: "głupie" duże sumy delayów
        if not args.no_sum_filter and S > sum_delay_max:
            filtered_delay_triples += 1
            continue

        # Format delays (zmień tu jeśli parser oczekuje innego formatu):
        delays_arg = f"1:{d1};2:{d2};3:{d3}"

        # Generuj pary lifetime
        if args.full_lifetimes:
            if lmax < d1:
                continue
            pairs = [(ta, tb) for ta in range(1, lmax + 1) for tb in range(d1, lmax + 1)]
        else:
            pairs = lifetime_pairs_reasonable(d1, d2, d3, lmax=lmax, max_pairs=args.max_pairs)
            if not pairs:
                continue

        for ta, tb in pairs:
            # FILTR 2: wymagaj S <= Ta i S <= Tb (o ile nie wyłączone)
            if not args.no_lifetime_sum_filter:
                if S >= ta or S >= tb:
                    filtered_by_lifetime += 1
                    continue

            out_name = f"{args.prefix}_D{d1}_D{d2}_D{d3}_L{ta}_L{tb}.protoc"
            out_path = outdir / out_name

            if args.skip_existing and out_path.exists():
                skipped += 1
                continue

            cmd = [
                "python3",
                args.script,
                args.ab,
                "--interpretations", args.interpretations,
                "--delays", delays_arg,
                "--ticket-lifetimes", f"Ta:{ta};Tb:{tb}",
                "--out", str(out_path),
            ]

            if args.dry_run:
                print("DRY:", " ".join(cmd))
            else:
                rc = subprocess.run(cmd).returncode
                if rc != 0:
                    print(f"ERROR rc={rc} for: {out_name}", file=sys.stderr)
                    return rc

            total += 1
            if args.limit and total >= args.limit:
                print(
                    f"Stopped after --limit={args.limit}. "
                    f"Ran={total}, skipped={skipped}, "
                    f"filtered_delay_triples={filtered_delay_triples}, filtered_by_lifetime={filtered_by_lifetime}, "
                    f"K={K_PROTO}, H={H}, Lmax={lmax}, sum_delay_max={sum_delay_max}"
                )
                return 0

    print(
        f"Done. Ran={total}, skipped_existing={skipped}, "
        f"filtered_delay_triples={filtered_delay_triples}, filtered_by_lifetime={filtered_by_lifetime}. "
        f"K={K_PROTO}, H={H}, Lmax={lmax}, sum_delay_max={sum_delay_max}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
