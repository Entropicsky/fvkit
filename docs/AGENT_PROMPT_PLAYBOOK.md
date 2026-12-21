# Agent Prompting Playbook: Lightweight Formal Verification (`fvkit`)

Works with Claude Code, Codex, Gemini CLI, Cursor, or any CLI coding agent on Python 3.12+ (`uv` optional for `z3-solver==5.5.0.0`). Repo: <https://github.com/answerrocket/fvkit>.

## 6-Line Glossary

- **Invariant:** A business rule that must never break (e.g., *"a canceled record can never be accepted via a share link"*).
- **Z3 (SMT Solver):** Searches algebraic rules for violating inputs instead of sampling examples.
- **`SAT`:** A counterexample exists in the model — verify live reachability before filing a bug.
- **`UNSAT`:** Zero combinations in the modeled space violate **this specific rule** (not a guarantee for unmodeled code).
- **`UNKNOWN` / `UNCHECKED`:** Solver timed out or BFS hit its bound — must **never** pass CI.
- **Mutant (`killed` / `survived` / `unviable`):** Injecting a small real-code bug; `unviable` (broken syntax/anchor) is never counted as `killed`.

---

## Prompt 0 — Smart Routing Scan (Read-Only, ~15 Min)

```text
Perform a strictly read-only scan of this codebase (do not edit files).
Run `python3 -m fvkit route <src_dir>` and score the top 5 subsystems on Q1-Q4:
  Q1: 5+ interacting flags, roles, rules, or states
  Q2: Rule duplicated across layers without a shared compiler (UI/API/worker/SQL)
  Q3: Silent failure impact (bypass, penny drift, double execution, privacy leak)
  Q4: Deterministic rule (not CSS, copy, or LLM tone)
Separate findings into Tier 1 (Z3 + PBT + cross-layer), Tier 2 (concurrency protocol),
Tier 3 (small pure kernel), and Skip. Wait for my pick before writing verifiers.
```

## Prompt 1 — Read-Only Invariant Discovery

```text
Act as a principal verification engineer. Perform a read-only discovery pass on
[SUBSYSTEM] at [GIT_REF]. Map every layer (UI, backend, worker, SQL/RLS, tests),
estimate the state space, list compiler-gap boundaries, and propose 5-10 concrete
falsifiable invariants in plain English with exact file:line anchors.
```

## Prompt 2 — Z3 SMT + Dual-Engine Fallback + Non-Vacuity Controls

```text
Write `verify_[DOMAIN].py` reading live source files via `--repo-root` (exit 2 if an
anchor moves). Requirements:
1. Encode parsed rules directly (zero hardcoded shadow models).
2. Assert BOTH antecedent feasibility AND a positive control before trusting `UNSAT`.
3. Use `z3.Optimize()` to print minimal `SAT` witnesses; verify against real code.
4. Support `--repo-root`, `--require-z3`, `--no-z3`, `--json`, and `--help` (before
   importing z3). Exit 0 pass, 1 violation/UNKNOWN, 2 moved anchor, 3 missing z3.
5. Add `test_verify_[DOMAIN].py` injecting real bug mutants for every invariant.
```

## Prompt 3 — Real-Code Differential & Stateful PBT

```text
Execute the verbatim production code for [SERVICE_OR_FUNCTION] across 1,000-5,000
randomized and boundary inputs (0, negatives, >= 100%, rounding halves, NULLs, 2^31,
DST transitions). Compare against the reference/Z3 model and shrink any multi-step
stateful failure to the shortest reproducible sequence.
```

## Prompt 4 — Cross-Layer Structural Audit

```text
Build a fast (< 2s) structural audit aligning [ENTITY_TYPE] across frontend, backend,
worker, and SQL/migration files (excluding tests). Verify actual guard placement,
enum/seed completeness, and auth/RLS policy parity — not bare keyword regexes.
```

## Prompt 5 — Automated Code Mutation Gate (`fvkit mutate`)

```text
Run `python3 -m fvkit mutate --repo-root <repo> --targets <core_files> --focus-fn <fn_name> --cmd "<verifier_cmd>" --max-mutants 40`.
For every `survived` mutant, decide whether it is:
  (a) a REAL verifier blind spot -> strengthen the verifier and confirm the mutant is killed;
  (b) a genuinely equivalent mutant -> document why no input distinguishes it.
Never count `unviable` mutants (exit 2/3 or parse failures) toward the mutation score.
```

## Prompt 6 — Blind Back-Translation Audit (`fvkit claimcheck`)

```text
Run `python3 -m fvkit claimcheck --repo-root <repo> --llm <verifier_files>` so each check
is summarized WITHOUT seeing its title or docstring and compared against its stated claim.
Manually inspect every `DISPUTED` or `GAP` item against the real verifier and source file;
fix weakened specs or clarify overly broad claims.
```

## Prompt 7 — Multi-Actor Concurrency & Trace Replay (`fvkit protocol-check`)

```text
Read [ASYNC_HANDLER_PATHS] and build a source-tagged `fvkit.protocol_trace.ProtocolModel`.
Split every action at `await`, DB query, lock acquisition/release, and external send.
Model retries, duplicate deliveries, and lease expiry. Run `fvkit protocol-check` to find
the shortest interleaving counterexample (or bounded PASS), verify any trace against real
code, record real execution traces to replay, and optionally export a `.tla` / `.cfg`
skeleton with `--export-tla` for TLC cross-checking.
```

## Solver Output Cheat Sheet

| Verdict | Meaning | Next Step |
| --- | --- | --- |
| `UNSAT` | Zero counterexamples in the modeled space for that rule | Verify non-vacuity, mutation score, and blind claimcheck |
| `SAT` | Counterexample exists in the model | Confirm live reachability; fix and re-run until `UNSAT` |
| `UNKNOWN` / `UNCHECKED` | Timed out or hit BFS state bound | Never pass CI; bound/decompose or increase limit |
| `MISSING` / `STRAY` | Undocumented trust waiver or dead allowlist path | Add ticket + reason or prune dead waiver |
| `DISPUTED` | Code checks less than the stated claim | Strengthen the check or narrow the claim honestly |
| `COUNTEREXAMPLE` | Shortest concurrent interleaving breaks safety | Verify await/lock boundary in real code and add atomic guard |
