# Anonymized Case Studies: Real Bug Classes Caught by Lightweight Formal Verification

All examples below are anonymized patterns drawn from multi-layer production SaaS, sync, payments, and analytics architectures. Organization names, repository paths, ticket IDs, and internal identifiers have been removed.

## 1. Permission-Matrix Dependency Closure (`2^83` Combinations)
- **Context:** A B2B quoting application with 83 role-permission toggles spread across UI templates, a frontend permission service, a backend dependency normalizer, and API controllers — covered by 87 example unit tests.
- **Finding A (Z3 `Optimize`):** Requesting only `RemoveQuotes` triggered Phase 1 to auto-add `ViewDeals` before Phase 2 stripped `RemoveQuotes` (for lacking `ManageQuotes`), silently granting read access to deal screens. Minimal witness: `[RemoveQuotes]`.
- **Finding B (Cross-Layer Audit):** `ApproveOrder` appeared in 17 UI gates while backend approval endpoints checked `ManageOrder`, locking out dedicated approvers and letting creators self-approve via direct API call.
- **Takeaway:** Reproduce the core bug in [`starter-demo/permissions/`](../starter-demo/permissions/).

## 2. Explicit Capability Escalation & 32-Bit Timer Overflow
- **Context:** A multi-tenant TypeScript + Python web platform with `2^47` capability combinations, sandboxed worker timeouts, and Postgres row-level security.
- **Finding A (Z3 Capability Lattice):** A broad `superuser` flag satisfied an explicit-only feature grant check when unrelated role flags were present.
- **Finding B (Symbolic Integer Bounds):** Passing `timeoutMs = 2,147,483,648` (`2^31`) overflowed a signed 32-bit timer cap and wrapped down to `1 ms` instead of waiting.
- **Finding C (128-Bit Address Parsing):** Modeling IPv6 egress filters as 128-bit BitVectors surfaced non-standard IPv4-embedded forms missed by string-prefix heuristics.

## 3. Canceling Adjustments & Odd-Cent Billing Splits
- **Context:** Commercial quoting and invoice calculators implemented across C# decimal math and TypeScript floating-point UI helpers.
- **Finding:** Guarding sales-tax loops with `if (adjustmentTotal != 0)` let a `+$2.50` taxable adjustment and `-$2.50` non-taxable adjustment net to `$0.00`, silently zeroing out `$0.01` of sales tax across dozens of repeated sites. Real-code differential testing also exposed IEEE-754 half-cent drift and unrounded margin formulas.

## 4. Multi-Actor Job Lease & Retry Races
- **Context:** Background workers and webhook handlers coordinating retries, cancellations, and lease expirations across async database calls.
- **Finding:** Splitting handlers at every `await` boundary revealed stale workers committing results after lease expiry and allowing duplicate side effects. Reproduce the pattern with [`starter-demo/concurrency/`](../starter-demo/concurrency/).

## 5. Privacy-by-Subtraction Leaks in Analytics Rollups
- **Context:** Monthly aggregated reports enforcing minimum-contributor suppression (`>= 3` contributors) alongside an additive 12-month rolling total.
- **Finding:** Suppressing a single-contributor month while publishing the 12-month total allowed simple subtraction (`117 - 110 = 7`) to recover the suppressed month's volume exactly. Offline SQL/AST checks caught the leak with zero warehouse compute.

## 6. Production Sweep & Verifier Self-Audit (`3,740` Files, `28` Bugs, `12` Blind Spots)
- **Context:** Routing `3,740` TypeScript and Python source files from a large multi-tenant web platform (`897` Tier 1, `180` Tier 2, `333` Tier 3, `2,330` Skip) and running targeted mutation, statement-chunked blind claim-checking, and multi-actor BFS protocol exploration across both production code and existing formal verifiers.
- **Cross-Tenant Removal + Zero-Count Approval-Gate Wipe (P0):** While the primary API enforced `org_id` checks on participant removal, two agent-tool paths fetched, deleted, and updated without `org_id` (read-only RLS did not guard application writes). Counting remaining approvers *with* the actor's `org_id` always returned `0 <= 1`, silently clearing `approval_required = false` on the victim tenant's item even when multiple approvers remained. Unified into one transactional `org_id`-scoped helper (Z3 witness flipped `SAT` → `UNSAT`).
- **Single-Use Invite & External-Reply CAS Races (High):** Retried email callbacks and concurrent link opens reset completed single-use invites back to editable states; missing pre-send `answered_at: null` claims risked duplicate external email/chat sends; nullable `source_id` keys bypassed Postgres unique constraints (`NULL != NULL`); and stale `updated_at` snapshots auto-paused freshly fixed webhook endpoints. Fixed with zero schema migrations using atomic CAS guards and derived SHA-256 idempotency keys.
- **Non-Monotonic Retry Counter (`1 -> 1`) & Credential-Rotation NULL-ABA (High):** After a partial retry made progress, the retry helper computed `1` and matched `1 == 1` against the stored counter, leaving the CAS token unchanged and allowing double-enqueues or post-refusal retries. In a companion sign-in test flow, a stale check matched `null == null` after credential rotation and rebound the old account destination onto new credentials.
- **Verifier Self-Audit Lifts (`fvkit mutate --focus-fn` + `claimcheck`):** Automated mutation proved several structural/regex-only checks were silently passing inverted security guards:
  - Formula/expression prototype-pollution verifier: **`0/10` (`0.0%`) → `10/10` (`100.0%`)** after adding live execution probes.
  - XML signature policy verifier: **`7/29` (`24.1%`) → `29/29` (`100.0%`)** after adding live signature/DOCTYPE/DEFLATE-bomb probes.
  - Business-day calendar helper: **`18/19` (`94.7%`) → `19/19` (`100.0%`)** after adding an all-holiday-week probe.
  - IPv6/egress network-address parser: **`38/43` (`88.4%`) → `42/43` (`97.7%` raw / `100.0%` non-equivalent)** plus fail-closed `else` handling in the SMT evaluator.
- **Outcome:** All `28` real production bugs fixed and merged across `6` PRs with **zero database migrations**; `23+` healthy subsystems verified clean; full 5-domain Z3 verification suite (`51` witnesses) runs in `8.9s`.
