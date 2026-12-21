# When to Use Formal Verification (and When NOT To)

**Core Limit:** Formal verification only proves the rules you write down for the code or model you check. Use it as a scalpel for silent combinatorial, cross-layer, and concurrency bugs — never as a substitute for UI testing, product design, or open-ended evaluations.

## The 30-Second Scoring Filter

| # | Question | Why It Matters |
| --- | --- | --- |
| **Q1** | **Do 5+ rules, flags, tiers, or states interact?** | Input combinations grow exponentially (`2^5 = 32`, `2^20 = 1,048,576`, `2^83 ≈ 9.67 × 10^24`). Example tests cover only corners. |
| **Q2** | **Does the rule live in 2+ places without a shared compiler?** | UI + API + worker + SQL/RLS drift apart silently. |
| **Q3** | **Would a bug stay silent instead of crashing loudly?** | Auth bypasses, penny drift, double-charged webhooks, and privacy leaks rarely throw `500` errors. |
| **Q4** | **Is the rule deterministic (objective right vs. wrong)?** | Solvers require crisp predicates (`tax >= 0`, `declined => not paid`, `at_most_one_active_lease`). |

- **Q4 = YES + >= 2 of Q1–Q3 = YES:** Run the full workflow (`fvkit route` will confirm Tier 1 or Tier 2).
- **Q4 = YES + 1 of Q1–Q3 = YES:** Run a targeted cross-layer or property-based check.
- **Q4 = NO (or 0 of Q1–Q3 = YES):** Stop — use standard tests, browser checks, or evals.

## Domain Matrix

| Domain | Verdict | Recommended Tier | Why |
| --- | --- | --- | --- |
| **RBAC, Permissions & Row-Level Security** | **HIGH ROI** | Tier 1 (Z3 + Cross-Layer) | `2^N` toggles + UI/API/DB drift hide privilege escalation. |
| **Pricing, Discounts, Tax & Billing Splits** | **HIGH ROI** | Tier 1 (Z3 `Optimize` + Real-Code PBT) | Stacked promos, canceling adjustments, and float-vs-decimal rounding drift. |
| **Workflow & Payment State Machines** | **HIGH ROI** | Tier 1 + Tier 2 | Enum drift, invalid terminal transitions, and late webhook overrides. |
| **Job Leases, Retries, Locks & Queues** | **HIGH ROI** | Tier 2 (`protocol-check` + Replay) | Non-atomic `await` splits and stale-worker double execution. |
| **Feature Flags, Entitlements & Bitmasks** | **HIGH ROI** | Tier 1 (Z3 BitVectors) | Trial expirations, downgrade leaks, and recovery-route lockouts. |
| **Privacy Suppression & Analytics ACLs** | **HIGH ROI** | Tier 1 (Offline Z3 + SQL Audit) | Cross-period subtraction leaks (`12mo - 11mo`) and missing tenant predicates. |
| **32-Bit Limits, Address Parsing & DST Math** | **HIGH ROI** | Tier 1 (BitVectors + Live Probes) | Signed 32-bit timer wraps, IPv6 normalization gaps, and DST spring-forward holes. |
| **Small Pure Leaf Kernels (No I/O, Integers Only)** | **GOOD FIT** | Tier 3 (In-Place Prover) | Ideal fit for Lean 4, Verus, LemmaScript, or Pulse. |
| **CSS Layout, Visual Polish & Animations** | **SKIP** | Standard Browser / Visual QA | No algebraic spec for visual balance. |
| **UX Copy, Flows & Onboarding Friction** | **SKIP** | Usability Testing | Requires human comprehension feedback. |
| **LLM Prompt Tone & Narrative Quality** | **SKIP** | Golden Evals | Open-ended quality, not crisp logical validity. |
| **Simple 1-to-1 CRUD Forms** | **SKIP** | Unit / Integration Tests | Tiny state space; standard tests suffice. |

## Knowing When to Stop

Once live runtime probes and mutation-hardened invariants show zero reachable bypasses, stop expanding regex heuristics to chase synthetic syntax tricks. Record the exact trust boundary in `fvkit trust-ledger`, lock the invariants in CI, and ship.
