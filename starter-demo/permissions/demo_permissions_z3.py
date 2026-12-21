#!/usr/bin/env python3
"""Teaching Demo: Simplified 10-Switch Reproduction of an 83-Permission Closure Bug.

Uses synthetic permission IDs (101-110) and names to demonstrate:
  - Inverting a safety invariant in Z3 across a 2^83 combinatorial space
  - Checking BOTH antecedent feasibility AND positive control (non-vacuity)
  - Minimizing the failing witness via z3.Optimize() ([104] RemoveQuotes)
  - Confirming the witness against the concrete Python implementation
  - Dual-engine --no-z3 fallback solving the 10-switch core exhaustively (1,024 checks)

Usage:
  uv run --with z3-solver==5.5.0.0 python3 demo_permissions_z3.py --buggy --require-z3
  uv run --with z3-solver==5.5.0.0 python3 demo_permissions_z3.py --require-z3
  python3 demo_permissions_z3.py --no-z3 [--buggy]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any

TOTAL_PERMISSION_SWITCHES = 83
KEY_IDS = (101, 102, 103, 104, 105, 106, 107, 108, 109, 110)
DEAL_DEPENDENTS = (103, 105, 107, 108, 109, 110)
QUOTE_GROUP_IDS = (102, 104, 106)
NAMES = {
    101: "ViewDeals",
    102: "ManageQuotes",
    103: "DeleteDeals",
    104: "RemoveQuotes",
    105: "EditDealStage",
    106: "EditQuotePricing",
    107: "SendQuoteAlerts",
    108: "CloseDealWon",
    109: "CreateDeals",
    110: "ArchiveDeals",
}


def normalize_python(requested_ids: set[int], *, buggy: bool) -> set[int]:
    out = set(requested_ids)
    if buggy:
        if (102 in out) or (104 in out):
            out.add(101)
        if 102 not in out:
            out.discard(104)
            out.discard(106)
        if 101 not in out:
            for dep in DEAL_DEPENDENTS:
                out.discard(dep)
    else:
        if 102 not in out:
            out.discard(104)
            out.discard(106)
        if 102 in out:
            out.add(101)
        if 101 not in out:
            for dep in DEAL_DEPENDENTS:
                out.discard(dep)
    return out


def _apply_symbolic_rules(z3_mod: Any, req: dict[int, Any], *, buggy: bool) -> dict[int, Any]:
    or_fn, and_fn = z3_mod.Or, z3_mod.And
    out = dict(req)
    if buggy:
        has_101 = or_fn(req[101], req[102], req[104])
        out[101] = has_101
        out[104] = and_fn(req[104], req[102])
        out[106] = and_fn(req[106], req[102])
        for dep in DEAL_DEPENDENTS:
            out[dep] = and_fn(req[dep], has_101)
    else:
        survives_104 = and_fn(req[104], req[102])
        survives_106 = and_fn(req[106], req[102])
        has_101 = or_fn(req[101], req[102], survives_104)
        out[101] = has_101
        out[104] = survives_104
        out[106] = survives_106
        for dep in DEAL_DEPENDENTS:
            out[dep] = and_fn(req[dep], has_101)
    return out


def run_z3(*, buggy: bool) -> dict[str, Any]:
    import z3

    t0 = time.perf_counter()
    req = {pid: z3.Bool(f"perm_{pid}") for pid in KEY_IDS}
    _others = [z3.Bool(f"other_{i}") for i in range(TOTAL_PERMISSION_SWITCHES - len(KEY_IDS))]
    out = _apply_symbolic_rules(z3, req, buggy=buggy)

    ant_solver = z3.Solver()
    ant_solver.add(z3.Not(req[101]), z3.Not(req[102]))
    antecedent_ok = ant_solver.check() == z3.sat

    pos_solver = z3.Solver()
    pos_solver.add(z3.Not(req[101]), req[102], out[101])
    positive_ok = pos_solver.check() == z3.sat

    opt = z3.Optimize()
    opt.add(z3.Not(req[101]), z3.Not(req[102]), out[101])
    opt.minimize(z3.Sum([z3.If(req[pid], 1, 0) for pid in KEY_IDS]))
    res = opt.check()
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    if res == z3.unknown:
        return {"engine": "z3", "verdict": "UNKNOWN", "elapsedMs": elapsed_ms, "nonVacuous": antecedent_ok and positive_ok}

    if res == z3.sat:
        model = opt.model()
        chosen = [pid for pid in KEY_IDS if z3.is_true(model.eval(req[pid], model_completion=True))]
        py_out = sorted(normalize_python(set(chosen), buggy=buggy))
        confirmed = (101 not in chosen) and (102 not in chosen) and (101 in py_out)
        return {
            "engine": "z3",
            "buggy": buggy,
            "verdict": "SAT_BUG_FOUND" if confirmed else "MODEL_MISMATCH",
            "nonVacuous": antecedent_ok and positive_ok,
            "antecedentFeasible": antecedent_ok,
            "positiveControlOk": positive_ok,
            "witnessConfirmedAgainstPython": confirmed,
            "minimalCounterexampleIds": chosen,
            "minimalCounterexampleNames": [NAMES[p] for p in chosen],
            "normalizedOutputIds": py_out,
            "normalizedOutputNames": [NAMES[p] for p in py_out],
            "elapsedMs": elapsed_ms,
        }

    return {
        "engine": "z3",
        "buggy": buggy,
        "verdict": "UNSAT_RULE_HOLDS_IN_MODEL" if (antecedent_ok and positive_ok) else "VACUOUS_INVALID",
        "nonVacuous": antecedent_ok and positive_ok,
        "antecedentFeasible": antecedent_ok,
        "positiveControlOk": positive_ok,
        "elapsedMs": elapsed_ms,
    }


def run_no_z3(*, buggy: bool) -> dict[str, Any]:
    t0 = time.perf_counter()
    antecedent_ok = False
    positive_ok = False
    best: list[int] | None = None
    best_out: list[int] = []

    for mask in range(1 << len(KEY_IDS)):
        req = {KEY_IDS[i] for i in range(len(KEY_IDS)) if (mask >> i) & 1}
        out = normalize_python(req, buggy=buggy)
        if 101 not in req and 102 not in req:
            antecedent_ok = True
            if 101 in out and (best is None or len(req) < len(best)):
                best = sorted(req)
                best_out = sorted(out)
        if 101 not in req and 102 in req and 101 in out:
            positive_ok = True

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    if best is not None:
        return {
            "engine": "no-z3-exhaustive",
            "buggy": buggy,
            "verdict": "SAT_BUG_FOUND",
            "nonVacuous": antecedent_ok and positive_ok,
            "antecedentFeasible": antecedent_ok,
            "positiveControlOk": positive_ok,
            "witnessConfirmedAgainstPython": True,
            "minimalCounterexampleIds": best,
            "minimalCounterexampleNames": [NAMES[p] for p in best],
            "normalizedOutputIds": best_out,
            "normalizedOutputNames": [NAMES[p] for p in best_out],
            "elapsedMs": elapsed_ms,
        }
    return {
        "engine": "no-z3-exhaustive",
        "buggy": buggy,
        "verdict": "UNSAT_RULE_HOLDS_IN_MODEL" if (antecedent_ok and positive_ok) else "VACUOUS_INVALID",
        "nonVacuous": antecedent_ok and positive_ok,
        "antecedentFeasible": antecedent_ok,
        "positiveControlOk": positive_ok,
        "elapsedMs": elapsed_ms,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Synthetic 10-switch permission closure demo.")
    ap.add_argument("--buggy", action="store_true", help="Run with the ordering bug enabled.")
    ap.add_argument("--require-z3", action="store_true", help="Fail with exit 3 if z3-solver is unavailable.")
    ap.add_argument("--no-z3", action="store_true", help="Use pure-Python exhaustive fallback.")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    if args.require_z3 and args.no_z3:
        print("Cannot pass both --require-z3 and --no-z3.", file=sys.stderr)
        return 2

    if args.no_z3:
        result = run_no_z3(buggy=args.buggy)
    else:
        try:
            import z3  # noqa: F401
        except ImportError:
            if args.require_z3:
                print("z3-solver is not installed; use uv run --with z3-solver==5.5.0.0 ...", file=sys.stderr)
                return 3
            result = run_no_z3(buggy=args.buggy)
        else:
            result = run_z3(buggy=args.buggy)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"[{result['engine']}] verdict={result['verdict']} ({result['elapsedMs']} ms)")
        if result.get("minimalCounterexampleIds"):
            print(f"  minimal input : {result['minimalCounterexampleIds']} {result['minimalCounterexampleNames']}")
            print(f"  leaked output : {result['normalizedOutputIds']} {result['normalizedOutputNames']}")

    if result["verdict"] == "UNSAT_RULE_HOLDS_IN_MODEL" and result["nonVacuous"]:
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
