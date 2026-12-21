"""4-Tier Smart Verification Router.

Inspects a file or directory and classifies each unit into the highest-ROI
verification strategy without rewriting whole business applications into theorem
provers:

- ``tier1-logic-xray``: Combinatorial rules, RBAC/RLS, pricing/tax math, state
  machines, or cross-layer boundaries -> Z3 SMT + real-code PBT + cross-layer audit.
- ``tier2-protocol-model``: Async concurrency, locks/leases, retries, queues, or
  multi-actor webhooks -> bounded state-space explorer + trace replay (+ TLA+).
- ``tier3-inplace-prover``: Pure, self-contained integer/algorithmic leaf kernel
  in TS/Rust/C/C#/Lean -> eligible for in-place provers (e.g., Lean/Verus/PDD Kit).
- ``skip-standard-tests``: Styling, layout, copy, simple CRUD, or prompt prose ->
  use standard unit tests, browser/visual review, or evals.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

LANG_BY_EXT: dict[str, str] = {
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".js": "javascript",
    ".mjs": "javascript",
    ".py": "python",
    ".cs": "csharp",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".go": "go",
    ".kt": "kotlin",
    ".sql": "sql",
    ".prisma": "prisma",
    ".lean": "lean",
    ".tla": "tla",
    ".css": "css",
    ".scss": "css",
    ".html": "html",
    ".md": "markdown",
    ".json": "json",
    ".yml": "yaml",
    ".yaml": "yaml",
}

SKIP_EXTS = {".css", ".scss", ".html", ".md", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".woff2"}
SKIP_DIR_PARTS = {
    ".git",
    "node_modules",
    "dist",
    "build",
    "bin",
    "obj",
    "__pycache__",
    "__tests__",
    "fixtures",
    ".venv",
    ".lake",
    "coverage",
}

LOGIC_PATTERNS = re.compile(
    r"\b("
    r"permission|capabilit|rbac|role|tenant|org_id|row\s+level\s+security|rls|"
    r"policy|entitlement|subscription|billing|pricing|discount|margin|markup|"
    r"tax|refund|invoice|payment|ledger|quota|allowance|suppress|anonym|"
    r"state|transition|status|workflow|guard|authorize|allowlist|blocklist|"
    r"ssrf|hmac|signature|saml|token|timezone|dst|formula|round"
    r")\b",
    re.IGNORECASE,
)

CONCURRENCY_PATTERNS = re.compile(
    r"\b("
    r"advisory_xact_lock|for\s+update|updlock|holdlock|lease|heartbeat|"
    r"idempoten|dedup|retry|backoff|dead[-_ ]?letter|servicebus|service\s+bus|"
    r"queue|worker|webhook|claim_version|optimistic|cas|compare.?and.?swap|"
    r"race|mutex|semaphore|lock|reentr|concurrent|parallel|cron|scheduler"
    r")\b",
    re.IGNORECASE,
)

FRAMEWORK_OR_IO_PATTERNS = re.compile(
    r"\b("
    r"async\s+def|async\s+function|await\b|prisma|sequelize|sqlalchemy|"
    r"express|fastify|trpc|controller|httpget|httppost|fetch\(|axios|"
    r"sqlconnection|dapper|entityframework|dbcontext|postgres|supabase|"
    r"react|angular|component|document\.|window\.|process\.env|fs\.|os\."
    r")",
    re.IGNORECASE,
)

FLOAT_OR_NON_PURE_TS = re.compile(
    r"\b(parseFloat|toFixed|Math\.pow|Math\.sqrt|Math\.random|Date\.now|new\s+Date|RegExp|JSON\.parse|try\s*\{|catch\s*\(|throw\s+new)\b"
)

INPLACE_ELIGIBLE_LANGS = {"rust", "c", "csharp", "typescript", "lean"}
TEST_NAME_RE = re.compile(r"(\.test\.|\.spec\.|Tests\.cs$|^test_.*\.py$|_test\.go$)", re.IGNORECASE)
PROMPT_OR_COPY_RE = re.compile(r"(prompt|copy|i18n|translation|locales?|theme|styles?)", re.IGNORECASE)


@dataclass(frozen=True)
class RouteDecision:
    path: str
    language: str
    tier: str
    reasons: list[str]
    recommended_tools: list[str]
    scores: dict[str, int]
    cross_layer_hint: bool


def _read_text(path: Path, max_bytes: int = 200_000) -> str:
    try:
        raw = path.read_bytes()[:max_bytes]
        return raw.decode("utf-8", errors="ignore")
    except OSError:
        return ""


def route_file(path: Path, root: Path | None = None) -> RouteDecision:
    rel = str(path.relative_to(root)) if root and path.is_relative_to(root) else str(path)
    ext = path.suffix.lower()
    lang = LANG_BY_EXT.get(ext, "other")

    if ext in SKIP_EXTS or PROMPT_OR_COPY_RE.search(rel):
        return RouteDecision(
            path=rel,
            language=lang,
            tier="skip-standard-tests",
            reasons=["Styling, documentation, markup, or prompt/copy asset is outside formal solver scope."],
            recommended_tools=["unit-tests", "playwright-or-visual-review", "llm-evals"],
            scores={"logic": 0, "concurrency": 0, "io_framework": 0},
            cross_layer_hint=False,
        )

    if TEST_NAME_RE.search(path.name):
        return RouteDecision(
            path=rel,
            language=lang,
            tier="skip-standard-tests",
            reasons=["Existing test file; verify production targets rather than test helpers."],
            recommended_tools=["standard-test-runner"],
            scores={"logic": 0, "concurrency": 0, "io_framework": 0},
            cross_layer_hint=False,
        )

    if lang == "lean":
        return RouteDecision(
            path=rel,
            language=lang,
            tier="tier3-inplace-prover",
            reasons=["Native Lean 4 source file."],
            recommended_tools=["lean4", "lake-build", "axiom-audit"],
            scores={"logic": 10, "concurrency": 0, "io_framework": 0},
            cross_layer_hint=False,
        )

    if lang == "tla":
        return RouteDecision(
            path=rel,
            language=lang,
            tier="tier2-protocol-model",
            reasons=["Existing TLA+ protocol specification."],
            recommended_tools=["tlc-or-apalache", "trace-replay"],
            scores={"logic": 5, "concurrency": 10, "io_framework": 0},
            cross_layer_hint=False,
        )

    text = _read_text(path)
    lines = [ln for ln in text.splitlines() if ln.strip()]
    logic_hits = len(LOGIC_PATTERNS.findall(text))
    conc_hits = len(CONCURRENCY_PATTERNS.findall(text))
    io_hits = len(FRAMEWORK_OR_IO_PATTERNS.findall(text))
    float_hits = len(FLOAT_OR_NON_PURE_TS.findall(text))
    branch_hits = len(re.findall(r"\b(if|else|switch|case|elif|when|match)\b", text)) + len(
        re.findall(r"\s\?\s", text)
    )

    # Cross-layer hint: schema, SQL, controllers, hooks, or DTOs
    cross_layer = bool(
        lang in {"sql", "prisma"}
        or re.search(r"(controller|guard|middleware|policy|hook|resolver|migration|dto|contract|enum)", rel, re.I)
    )

    scores = {
        "logic": logic_hits,
        "concurrency": conc_hits,
        "io_framework": io_hits,
        "branches": branch_hits,
        "loc": len(lines),
    }

    reasons: list[str] = []
    # Tier 2: meaningful concurrency/protocol surface
    if conc_hits >= 4 or (conc_hits >= 2 and re.search(r"(lock|lease|retry|webhook|worker|claim|queue)", rel, re.I)):
        reasons.append(f"Detected {conc_hits} concurrency/protocol signals (locks, leases, retries, webhooks, or CAS).")
        tools = ["fvkit-protocol-check", "trace-replay", "tla-export"]
        if logic_hits >= 5:
            tools.append("z3-logic-xray")
            reasons.append(f"Also carries {logic_hits} business-rule signals; pair with Z3 static invariants.")
        return RouteDecision(
            path=rel,
            language=lang,
            tier="tier2-protocol-model",
            reasons=reasons,
            recommended_tools=tools,
            scores=scores,
            cross_layer_hint=cross_layer,
        )

    # Tier 3: small, pure, self-contained leaf kernel in an in-place-provable language
    if (
        lang in INPLACE_ELIGIBLE_LANGS
        and io_hits == 0
        and float_hits == 0
        and 10 <= len(lines) <= 220
        and (branch_hits >= 2 or logic_hits >= 2)
    ):
        backend = {
            "typescript": "lemmascript-or-pdd-kit",
            "rust": "verus-or-pdd-kit",
            "csharp": "pal-csharp-or-pdd-kit",
            "c": "pulse-c-or-pdd-kit",
        }.get(lang, "in-place-prover")
        reasons.append(
            f"Pure {lang} leaf module ({len(lines)} non-empty lines, 0 I/O/framework hits, 0 float/date hazards)."
        )
        return RouteDecision(
            path=rel,
            language=lang,
            tier="tier3-inplace-prover",
            reasons=reasons,
            recommended_tools=[backend, "fvkit-mutate", "fvkit-claimcheck"],
            scores=scores,
            cross_layer_hint=cross_layer,
        )

    # Tier 1: Logic X-Ray (high-ROI business logic, RLS/SQL, cross-layer rules)
    if logic_hits >= 5 or (cross_layer and (logic_hits >= 2 or branch_hits >= 3)) or (lang in {"sql", "prisma"} and re.search(r"row level security|policy|grant|revoke|security\s+(definer|invoker)", text, re.I)):
        if logic_hits >= 5:
            reasons.append(f"High combinatorial/domain-rule density ({logic_hits} rule hits, {branch_hits} branches).")
        if cross_layer:
            reasons.append("Sits on a cross-layer boundary (UI/API/DB/policy) without a shared compiler.")
        if io_hits > 0:
            reasons.append(f"Contains {io_hits} framework/I/O references — prefer live-source Z3 + PBT over pure-subset provers.")
        if float_hits > 0:
            reasons.append(f"Contains {float_hits} float/date/exception constructs — unsuitable for integer-only subsets.")
        return RouteDecision(
            path=rel,
            language=lang,
            tier="tier1-logic-xray",
            reasons=reasons,
            recommended_tools=["z3-smt-invariant", "real-code-pbt", "cross-layer-audit", "fvkit-mutate"],
            scores=scores,
            cross_layer_hint=cross_layer,
        )

    return RouteDecision(
        path=rel,
        language=lang,
        tier="skip-standard-tests",
        reasons=[f"Low formal-method signal (logic={logic_hits}, concurrency={conc_hits}, branches={branch_hits})."],
        recommended_tools=["unit-tests", "integration-tests"],
        scores=scores,
        cross_layer_hint=cross_layer,
    )


def route_path(target: Path, *, max_files: int = 2000) -> dict[str, Any]:
    target = target.resolve()
    if target.is_file():
        decisions = [route_file(target, target.parent)]
    else:
        files: list[Path] = []
        for p in sorted(target.rglob("*")):
            if any(part in SKIP_DIR_PARTS for part in p.parts):
                continue
            if p.is_file() and p.suffix.lower() in LANG_BY_EXT:
                files.append(p)
                if len(files) >= max_files:
                    break
        decisions = [route_file(p, target) for p in files]

    counts: dict[str, int] = {
        "tier1-logic-xray": 0,
        "tier2-protocol-model": 0,
        "tier3-inplace-prover": 0,
        "skip-standard-tests": 0,
    }
    for d in decisions:
        counts[d.tier] = counts.get(d.tier, 0) + 1

    return {
        "root": str(target),
        "totalFiles": len(decisions),
        "counts": counts,
        "decisions": [asdict(d) for d in decisions],
    }


def format_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Verification Routing Report",
        "",
        f"- **Scanned:** `{report['totalFiles']}` files",
        f"- **Tier 1 (Z3 + PBT + Cross-Layer):** `{report['counts'].get('tier1-logic-xray', 0)}`",
        f"- **Tier 2 (Protocol / Concurrency Model):** `{report['counts'].get('tier2-protocol-model', 0)}`",
        f"- **Tier 3 (In-Place Prover Leaf Kernel):** `{report['counts'].get('tier3-inplace-prover', 0)}`",
        f"- **Skip (Standard Tests / Evals):** `{report['counts'].get('skip-standard-tests', 0)}`",
        "",
    ]
    non_skip = [d for d in report["decisions"] if d["tier"] != "skip-standard-tests"]
    if non_skip:
        lines.extend(["| File | Lang | Tier | Recommended Tools |", "| --- | --- | --- | --- |"])
        for d in non_skip[:100]:
            tools = ", ".join(d["recommended_tools"])
            lines.append(f"| `{d['path']}` | {d['language']} | `{d['tier']}` | {tools} |")
    return "\n".join(lines) + "\n"


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2)
