"""Command-line interface for fvkit."""

from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path

from . import __version__, claimcheck, mutate, protocol_trace, router, scrub_audit, trust_ledger


def _load_protocol_module(path: Path) -> protocol_trace.ProtocolModel:
    spec = importlib.util.spec_from_file_location("fvkit_user_protocol", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not import protocol file: {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if not hasattr(mod, "build_model"):
        raise RuntimeError(f"Protocol module {path} must define build_model() -> ProtocolModel")
    return mod.build_model()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="fvkit", description="Lightweight formal verification toolkit.")
    p.add_argument("--version", action="version", version=f"fvkit {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    # route
    pr = sub.add_parser("route", help="Route files to Tier 1/2/3 verification or skip.")
    pr.add_argument("target", type=Path)
    pr.add_argument("--max-files", type=int, default=2000)
    pr.add_argument("--json", action="store_true")

    # trust-ledger
    pt = sub.add_parser("trust-ledger", help="Audit formal verifiers and emit a 4-bucket trust report.")
    pt.add_argument("formal_dir", type=Path)
    pt.add_argument("--repo-root", type=Path, default=None)
    pt.add_argument("--json", action="store_true")

    # mutate
    pm = sub.add_parser("mutate", help="Run automated syntax-aware code mutation against a verifier.")
    pm.add_argument("--repo-root", type=Path, required=True)
    pm.add_argument("--targets", nargs="+", required=True, help="Relative paths inside --repo-root.")
    pm.add_argument("--cmd", required=True, help="Command template; use {repo_root} placeholder.")
    pm.add_argument("--max-mutants", type=int, default=30)
    pm.add_argument("--seed", type=int, default=42)
    pm.add_argument("--timeout", type=float, default=15.0)
    pm.add_argument("--workers", type=int, default=4)
    pm.add_argument("--filter-regex", default=None)
    pm.add_argument("--focus-fn", action="append", default=None, help="Limit mutants to named function(s); repeatable.")
    pm.add_argument("--json", action="store_true")

    # claimcheck
    pc = sub.add_parser("claimcheck", help="Blind back-translation audit of verifier claims.")
    pc.add_argument("files", nargs="+", type=Path)
    pc.add_argument("--repo-root", type=Path, default=None)
    pc.add_argument("--llm", action="store_true", help="Run two-pass blind LLM audit via gemini-api.")
    pc.add_argument("--gemini-bin", default=claimcheck.DEFAULT_GEMINI_BIN)
    pc.add_argument("--model", default=claimcheck.DEFAULT_LLM_MODEL)
    pc.add_argument("--cache-dir", type=Path, default=None)
    pc.add_argument("--max-claims", type=int, default=8)
    pc.add_argument("--timeout", type=float, default=45.0)
    pc.add_argument("--workers", type=int, default=4)
    pc.add_argument("--json", action="store_true")

    # protocol-check
    pp = sub.add_parser("protocol-check", help="Run bounded multi-actor BFS check, trace replay, or TLA+ export.")
    pp.add_argument("model_file", type=Path)
    pp.add_argument("--max-states", type=int, default=100_000)
    pp.add_argument("--check-deadlock", action="store_true")
    pp.add_argument("--export-tla", type=Path, default=None)
    pp.add_argument("--traces", type=Path, default=None, help="JSON file containing recorded execution traces.")
    pp.add_argument("--json", action="store_true")

    # scrub-audit
    ps = sub.add_parser("scrub-audit", help="Scan a directory for secrets, local paths, or blocklisted terms.")
    ps.add_argument("target", type=Path)
    ps.add_argument("--blocklist", type=Path, default=None)
    ps.add_argument("--json", action="store_true")

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "route":
        rep = router.route_path(args.target, max_files=args.max_files)
        print(router.to_json(rep) if args.json else router.format_markdown(rep))
        return 0

    if args.command == "trust-ledger":
        rep = trust_ledger.audit_formal_dir(args.formal_dir, repo_root=args.repo_root)
        print(trust_ledger.to_json(rep) if args.json else trust_ledger.format_markdown(rep))
        return 0 if rep["status"] == "JUSTIFIED" else 1

    if args.command == "mutate":
        rep = mutate.run_mutation_audit(
            args.repo_root,
            args.targets,
            args.cmd,
            max_mutants=args.max_mutants,
            seed=args.seed,
            timeout_s=args.timeout,
            workers=args.workers,
            filter_regex=args.filter_regex,
            focus_fns=args.focus_fn,
        )
        print(mutate.to_json(rep) if args.json else mutate.format_markdown(rep))
        return 0 if rep["status"] == "PASS" else 1

    if args.command == "claimcheck":
        rep = claimcheck.run_claimcheck(
            args.files,
            repo_root=args.repo_root,
            use_llm=args.llm,
            gemini_bin=args.gemini_bin,
            model=args.model,
            cache_dir=args.cache_dir,
            max_claims_per_file=args.max_claims,
            timeout_s=args.timeout,
            workers=args.workers,
        )
        print(claimcheck.to_json(rep) if args.json else claimcheck.format_markdown(rep))
        return 0 if rep["status"] == "PASS" else 1

    if args.command == "protocol-check":
        import json

        model = _load_protocol_module(args.model_file)
        if args.export_tla:
            tla_p, cfg_p = protocol_trace.export_tla(model, args.export_tla)
            print(f"Exported TLA+ skeleton: {tla_p} and {cfg_p}", file=sys.stderr)
        res = protocol_trace.check_protocol(model, max_states=args.max_states, check_deadlock=args.check_deadlock)
        if args.traces:
            traces = json.loads(args.traces.read_text(encoding="utf-8"))
            rep = protocol_trace.replay_traces(model, traces)
            print(json.dumps({"check": res.__dict__, "replay": rep}, indent=2))
            return 0 if res.status == "PASS" and rep["status"] == "PASS" else 1
        print(protocol_trace.result_to_json(res) if args.json else protocol_trace.format_result_markdown(res))
        return 0 if res.status == "PASS" else 1

    if args.command == "scrub-audit":
        rep = scrub_audit.scan_directory(args.target, blocklist_path=args.blocklist)
        print(scrub_audit.to_json(rep) if args.json else scrub_audit.format_markdown(rep))
        return 0 if rep["status"] == "PASS" else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
