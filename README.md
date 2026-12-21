# Formal Verification Kit (`fvkit`)

A lightweight, MIT-licensed formal verification toolkit for everyday engineering teams using AI coding agents (**Claude Code, Codex, Gemini CLI, Cursor, or any CLI agent**).

Instead of rewriting your entire web app into Lean 4 or Coq, this kit pairs **live-source Z3 SMT proofs**, **real-code property-based testing**, and **cross-layer audits** with six practical tools informed by open-source Proof-Driven Development workflows:

1. **4-Tier Smart Router (`fvkit route`)** — Tells you which files deserve Z3 + cross-layer checks, which need multi-actor concurrency models, which small pure kernels fit in-place theorem provers, and which to skip for ordinary tests.
2. **Trust Ledger & 4-Bucket Report (`fvkit trust-ledger`)** — Inventories every allowlist, waiver, `TRUSTED` assumption, and non-vacuity check; flags `MISSING` justifications and `STRAY` dead paths; and emits a plain-English `PROVEN` / `TESTED` / `TRUSTED` / `OUT_OF_SCOPE` report.
3. **Code Mutation Spec-Quality Gate (`fvkit mutate`)** — Automatically mutates real `.ts`, `.cs`, `.py`, and `.sql` code to expose blind spots in your verifier. Separates `killed`, `survived`, and `unviable` mutants (never inflating scores with broken syntax).
4. **Blind Back-Translation Auditor (`fvkit claimcheck`)** — Strips claims and docstrings from verifier functions, asks an independent pass what the code *actually* checks, and flags `DISPUTED` or weakened specs.
5. **Multi-Actor Protocol Explorer & Trace Replay (`fvkit protocol-check`)** — Zero-Java bounded BFS concurrency checker for locks, leases, retries, webhooks, and non-atomic `await` boundaries, with real-code JSON trace replay and optional TLA+ skeleton export.
6. **Zero-Leak Privacy Scanner (`fvkit scrub-audit`)** — Scans repos for secrets, local machine paths, ticket refs, and optional private blocklists before sharing.

## Quickstart

Requires **Python 3.12+** (zero required third-party dependencies for the CLI). Add `z3-solver==5.5.0.0` (e.g. via `uv`) for Z3 demos and SMT checks. For `fvkit claimcheck --llm`, install a compatible CLI such as `gemini-api` on `PATH` (or override with `--gemini-bin`, `FVKIT_GEMINI_BIN`, and `--model`).

```bash
# 0. Clone and optionally install in editable mode
git clone https://github.com/answerrocket/fvkit.git
cd fvkit
# optional: pip install -e .  (provides global `fvkit` CLI)

# 1. Run the kit's own test suite
uv run --with z3-solver==5.5.0.0 python3 -m unittest discover -s tests -v

# 2. Try Demo 1: Permission-closure ordering bug (2^83 state space)
uv run --with z3-solver==5.5.0.0 python3 starter-demo/permissions/demo_permissions_z3.py --buggy --require-z3  # exits 1 with counterexample
uv run --with z3-solver==5.5.0.0 python3 starter-demo/permissions/demo_permissions_z3.py --require-z3
python3 starter-demo/permissions/demo_permissions_z3.py --no-z3

# 3. Try Demo 2: Multi-actor job-lease double-execution race (zero Java required)
python3 -m fvkit protocol-check starter-demo/concurrency/demo_lease_protocol.py  # exits 1 with counterexample
FVKIT_LEASE_FIXED=1 python3 -m fvkit protocol-check starter-demo/concurrency/demo_lease_protocol.py

# 4. Route a codebase to see where formal verification actually pays off (pass --max-files 5000 for large repos)
python3 -m fvkit route path/to/your/src

# 5. Audit an existing formal verifier suite
python3 -m fvkit trust-ledger path/to/scripts/formal --repo-root path/to/repo
python3 -m fvkit claimcheck path/to/scripts/formal/*/verify_*.py --repo-root path/to/repo
```

## Run Targeted Code Mutation Against a Verifier

```bash
python3 -m fvkit mutate \
  --repo-root /path/to/repo \
  --targets src/auth/resolver.ts src/billing/tax.ts \
  --focus-fn resolveCapabilities \
  --cmd "uv run --with z3-solver==5.5.0.0 python3 {repo_root}/scripts/run-formal-checks.py --require-z3" \
  --max-mutants 30
```

`--focus-fn` is repeatable (AST-scoped for Python, balanced-brace-scoped for TypeScript/JavaScript/C#) and fails closed if a target function is missing. Exit codes: `0` = every judged mutant killed, `1` = surviving mutants or errors found (inspect for verifier blind spots vs. equivalent mutants). Note: `--cmd` is executed via `shlex.split` without a shell, so wrap pipelines, `&&`, or inline `ENV=val` prefixes in `sh -c '...'`.

## Built on Lightweight Z3 + Inspired by Microsoft Research / GitHub Next `pdd-kit`

We started with a lightweight, live-source verification workflow built for fast-moving SaaS stacks — pairing **Z3 SMT proofs**, **real-code property-based testing**, and **cross-layer audits** directly against TypeScript, Python, C#, and SQL source files in seconds, with zero shadow Lean/Coq codebase to drift every sprint and zero Java runtime required.

When **Microsoft Research / GitHub Next** released [`pdd-kit`](https://github.com/githubnext/pdd-kit) (MIT License, Copyright GitHub, Inc.), four of their workflow ideas sharply complemented our stack. `fvkit` adapts those ideas in clean-room Python 3.12+ and extends them with targeted `--focus-fn` mutation, statement-chunked blind claim-checking, multi-actor BFS protocol checking with JSON trace replay, and automated privacy-scrub auditing — giving teams both fast live-source proofs and honest self-audits of their own verifiers.

## Anonymized Production Benchmark

In a full read-only sweep and hardening wave across a large multi-tenant TypeScript/Python web platform (details anonymized — see [`docs/CASE_STUDIES.md`](./docs/CASE_STUDIES.md)):

- **Codebase routed:** `3,740` production source files (`897` Tier 1, `180` Tier 2, `333` Tier 3, `2,330` Skip)
- **Live bugs caught & fixed:** **`28` real production bugs** (1 critical cross-tenant removal + approval-gate bypass, 9 high, 15 medium/low-medium, 3 low) fixed across **`6` merged PRs** with **zero database schema migrations**
- **Verifier blind spots caught:** **`12` gaps** exposed inside existing formal verifiers using `fvkit mutate --focus-fn` and chunked `fvkit claimcheck --llm`:
  - Formula/expression guard verifier: **`0.0%` → `100.0%`** mutation kill rate (`0/10` → `10/10`)
  - XML signature policy verifier: **`24.1%` → `100.0%`** mutation kill rate (`7/29` → `29/29`)
  - Business-day calendar helper: **`94.7%` → `100.0%`** mutation kill rate (`18/19` → `19/19`)
  - IPv6/egress network-address parser: **`88.4%` → `97.7%`** raw / **`100.0%` non-equivalent** (`38/43` → `42/43`; sole survivor is provably equivalent)
- **Verified-safe subsystems:** **`23+` critical subsystems** proved clean (including `100%` mutation scores on core permissions/RLS, state transitions, and plugin validation) — preventing needless rewrites of healthy code
- **Fast CI gate:** Full 5-domain Z3 suite (`51` Z3 witnesses) completes in **`8.9s`** (`--no-z3`: `8.7s`)

## What's Inside

| Path | Purpose |
| --- | --- |
| [`fvkit/`](./fvkit/) | Clean-room Python 3.12+ CLI (`route`, `trust-ledger`, `mutate`, `claimcheck`, `protocol-check`, `scrub-audit`) |
| [`skill/SKILL.md`](./skill/SKILL.md) | Drop-in coding-agent skill (8 rules for everyday SaaS formal verification) |
| [`docs/WHEN_TO_USE_RUBRIC.md`](./docs/WHEN_TO_USE_RUBRIC.md) | 30-second ROI filter + Gold Mine vs. Skip matrix |
| [`docs/AGENT_PROMPT_PLAYBOOK.md`](./docs/AGENT_PROMPT_PLAYBOOK.md) | Copy-paste Prompts 0–7 + solver output cheat sheet |
| [`docs/CASE_STUDIES.md`](./docs/CASE_STUDIES.md) | Fully anonymized engineering case studies (6 studies across real SaaS, sync, payments, and analytics stacks) |
| [`starter-demo/permissions/`](./starter-demo/permissions/) | Standalone Z3 + `--no-z3` permission-matrix bug & fix demo |
| [`starter-demo/concurrency/`](./starter-demo/concurrency/) | Standalone multi-actor lease race demo with trace replay & TLA+ export |
| [`tests/`](./tests/) | Automated unit tests for all CLI modules and demos |

## When NOT to Use Formal Verification

Formal verification only proves the rules you write down for the code you model. Skip it for CSS layout, visual polish, UX copy, simple CRUD forms, and open-ended LLM prompt quality. See [`docs/WHEN_TO_USE_RUBRIC.md`](./docs/WHEN_TO_USE_RUBRIC.md).

## License & Attributions

MIT License (`Copyright (c) 2026 AnswerRocket`) — see [`LICENSE`](./LICENSE) and [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md). Workflow inspirations credited to [GitHub Next / Microsoft Research `pdd-kit`](https://github.com/githubnext/pdd-kit) (MIT License).
