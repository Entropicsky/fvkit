# Third-Party Notices and Design Attributions

This repository is published by AnswerRocket under the MIT License (see [`LICENSE`](./LICENSE)).
It contains **no** copied third-party source code, binaries, or copyleft/GPL/LGPL components.
All code in `fvkit/`, `starter-demo/`, and `tests/` is original clean-room Python 3.12+ code.

## Optional Runtime Dependencies

| Package | License | How It Is Used |
| --- | --- | --- |
| [Z3 (`z3-solver`)](https://github.com/Z3Prover/z3) | MIT | Optional SMT solver invoked by `starter-demo/permissions` and user-authored Z3 verifiers (`uv run --with z3-solver==5.5.0.0 ...`). |

## Workflow & Architectural Inspirations

Several verification workflow ideas in this kit build on publicly documented ideas from the open-source formal methods community:

- **[GitHub Next / Microsoft Research `pdd-kit`](https://github.com/githubnext/pdd-kit)** (MIT License, Copyright GitHub, Inc.):
  Inspired four concepts adapted here for fast, cross-layer, everyday SaaS verification:
  1. Spec-quality mutation gating (distinguishing `killed`, `survived`, and `unviable` mutants rather than counting broken syntax as killed).
  2. Blind back-translation spec auditing (inspired by `claimcheck`: summarizing what the code/clauses actually enforce without seeing the prose claim, then comparing against the claim).
  3. Explicit Trust Ledger reporting (`PROVEN`, `TESTED`, `TRUSTED`, `OUT_OF_SCOPE`, flagging `MISSING` justifications and `STRAY` dead waivers).
  4. Multi-actor concurrency modeling paired with real-code trace replay (inspired by PDD Kit's TLA+ `crosscheck` workflow).
- **[TLA+ Tools (`tlaplus/tlaplus`)](https://github.com/tlaplus/tlaplus)** (MIT License):
  Optional downstream checker when exporting `.tla` / `.cfg` skeletons from `fvkit protocol-check --export-tla`.
