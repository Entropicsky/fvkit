---
name: formal-verification
description: Run AI-assisted lightweight formal verification (Z3 SMT proofs, real-code property-based testing with shrinking, cross-layer audits, mutation testing, blind back-translation spec review, trust ledgers, and multi-actor concurrency checks) on deterministic business logic such as RBAC/RLS, pricing/tax math, state machines, feature flags, webhooks, and async locks/leases. Skip for CSS, layout, UX copy, LLM prompt tone, or simple linear CRUD.
---

# Lightweight Formal Verification Workflow (`fvkit`)

Do **not** rewrite whole web applications into interactive theorem provers by default. Route each unit to the lightest tool that actually proves the risk.

## 30-Second Trigger Gate

Score the target subsystem on 4 Yes/No questions:
1. **Combinatorial explosion?** 5+ interacting flags, roles, tax rules, or states.
2. **Compiler gap?** The same rule lives in 2+ layers without a shared compiler (UI <-> API <-> worker <-> SQL/RLS).
3. **Silent failure impact?** Edge cases cause auth bypass, penny drift, zombie state, double execution, or privacy leak without crashing.
4. **Deterministic logic?** Objective right vs. wrong behavior (not visual polish, UX copy, or prompt tone).

- **Q4 = YES and >= 2 of Q1–Q3 = YES:** Run the full workflow (use `python3 -m fvkit route <path>` to confirm tier).
- **Q4 = YES and 1 of Q1–Q3 = YES:** Run a targeted cross-layer or fuzz check.
- **Otherwise:** Skip formal methods and use standard tests, browser review, or evals.

## 3 Verification Tiers (+ Skip)

1. **Tier 1 — Logic X-Ray (`Z3` + real-code `PBT` + cross-layer audit):** Default for business logic, RBAC/RLS, pricing/tax, API/UI/SQL parity, and frameworks/I/O.
2. **Tier 2 — Protocol Model (`fvkit protocol-check` + trace replay + optional TLA+):** Required for multi-actor concurrency, leases, retries, webhooks, out-of-order delivery, and `await`-boundary races.
3. **Tier 3 — In-Place Prover (`Lean` / `Verus` / `LemmaScript` / `Pulse`):** Reserve for small, pure, self-contained leaf kernels (integer math, parsers, codecs) with zero I/O or float hazards.

## Eight Non-Negotiable Rules

1. **Anchor to Live Source (Fail Closed):** Parse constants, enums, policies, and branches from `--repo-root`. Exit `2` if an anchor moves; never pass silently on empty regex matches.
2. **Shrink Every Counterexample & Confirm Reachability:** Minimize `SAT` witnesses via `z3.Optimize()` and shrink fuzz/BFS traces. Confirm against real runtime code before filing a bug.
3. **Triage Honestly:** Separate surgical PR fixes, tracked architectural follow-ups, and masked/latent landmines cleanly.
4. **Wire Fast CI With a Ticketed Allowlist Ratchet:** Keep per-PR gates fast (target `< 4s`); path-gate heavy mutation suites to verifier edits. Record approved debt with ticket ID + reason.
5. **Dual-Engine Consistency & Explicit Bounds:** Confirm Z3 matches `--no-z3` (where justified) and verify `SAT` flips to `UNSAT` after fixing. Never treat `UNKNOWN` or bounded-search exhaustion as an unbounded proof.
6. **Negative-Mutation Self-Tests + Code Mutation (`fvkit mutate --focus-fn`):** Pair unit-level fake-bug tests (`test_verify_*.py`) with automated mutation on real production source (`killed`, `survived`, `unviable` — never count `unviable` as killed).
7. **Blind Back-Translation Spec Audit (`fvkit claimcheck`):** Have a separate pass summarize what each check *actually* enforces without seeing the title or docstring, then flag any weakened, regex-only, or incomplete spec.
8. **Explicit Trust Ledger (`fvkit trust-ledger`):** Classify every claim into `PROVEN`, `TESTED`, `TRUSTED`, or `OUT_OF_SCOPE`. Flag every `MISSING` justification, `STRAY` dead waiver, and silent `except` assumption.

## Standard Exit Codes

- `0`: All active checks proved (with non-vacuity controls passing)
- `1`: Violation / `SAT` / surviving mutant / `UNKNOWN` / timeout
- `2`: Invalid CLI usage or missing/moved code anchor
- `3`: Required solver (`--require-z3`) unavailable
