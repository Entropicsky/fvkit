"""Pure-Python Multi-Actor Protocol Explorer, Trace Replay & TLA+ Exporter.

Provides TLA+-style bounded interleaving model checking with zero Java runtime
required:

- Models multiple concurrent actors, non-atomic ``await``/I/O splits, retries,
  network message duplication/loss, crashes, and lock/lease expiry.
- Runs breadth-first search (BFS) up to ``max_states`` and reports:
  - ``PASS`` (exhaustive exploration of the bounded model, all invariants hold)
  - ``COUNTEREXAMPLE`` (shortest concrete interleaving trace violating an invariant)
  - ``UNCHECKED`` (hit ``max_states`` bound before exhausting the state space)
- **Trace Replay (`replay_traces`)**: Verifies recorded execution traces from
  real production runs against the model's transition relation.
- **TLA+ Export (`export_tla`)**: Emits a starter ``<Module>.tla`` and
  ``MC<Module>.cfg`` skeleton for optional downstream TLC verification.
"""

from __future__ import annotations

import json
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Hashable

State = Any
ActionFn = Callable[[State], list[tuple[str, State]]]
InvariantFn = Callable[[State], str | None]  # returns error msg if violated, else None


@dataclass(frozen=True)
class ProtocolModel:
    name: str
    init_states: list[State]
    next_actions: ActionFn
    invariants: dict[str, InvariantFn]
    key_fn: Callable[[State], Hashable] = lambda s: json.dumps(s, sort_keys=True)
    source_tags: list[str] | None = None
    idealizations: list[str] | None = None
    tla_vars: list[str] | None = None


@dataclass(frozen=True)
class ModelCheckResult:
    model: str
    status: str  # PASS | COUNTEREXAMPLE | UNCHECKED
    states_explored: int
    transitions_explored: int
    max_states: int
    violated_invariant: str | None
    violation_detail: str | None
    trace: list[dict[str, Any]]
    idealizations: list[str]
    source_tags: list[str]


def check_protocol(model: ProtocolModel, *, max_states: int = 100_000, check_deadlock: bool = False) -> ModelCheckResult:
    seen: set[Hashable] = set()
    queue: deque[tuple[State, list[dict[str, Any]]]] = deque()
    transitions = 0

    for idx, init in enumerate(model.init_states):
        k = model.key_fn(init)
        if k in seen:
            continue
        seen.add(k)
        step = [{"action": f"Init[{idx}]", "state": init}]
        for inv_name, inv_fn in model.invariants.items():
            err = inv_fn(init)
            if err is not None:
                return ModelCheckResult(
                    model=model.name,
                    status="COUNTEREXAMPLE",
                    states_explored=len(seen),
                    transitions_explored=0,
                    max_states=max_states,
                    violated_invariant=inv_name,
                    violation_detail=err,
                    trace=step,
                    idealizations=list(model.idealizations or []),
                    source_tags=list(model.source_tags or []),
                )
        queue.append((init, step))

    while queue:
        state, trace = queue.popleft()
        succs = model.next_actions(state)
        if check_deadlock and not succs:
            return ModelCheckResult(
                model=model.name,
                status="COUNTEREXAMPLE",
                states_explored=len(seen),
                transitions_explored=transitions,
                max_states=max_states,
                violated_invariant="NoDeadlock",
                violation_detail="Reached terminal state with zero enabled actions.",
                trace=trace,
                idealizations=list(model.idealizations or []),
                source_tags=list(model.source_tags or []),
            )
        for action_label, nxt in succs:
            transitions += 1
            nxt_trace = trace + [{"action": action_label, "state": nxt}]
            for inv_name, inv_fn in model.invariants.items():
                err = inv_fn(nxt)
                if err is not None:
                    return ModelCheckResult(
                        model=model.name,
                        status="COUNTEREXAMPLE",
                        states_explored=len(seen),
                        transitions_explored=transitions,
                        max_states=max_states,
                        violated_invariant=inv_name,
                        violation_detail=err,
                        trace=nxt_trace,
                        idealizations=list(model.idealizations or []),
                        source_tags=list(model.source_tags or []),
                    )
            k = model.key_fn(nxt)
            if k not in seen:
                if len(seen) >= max_states:
                    return ModelCheckResult(
                        model=model.name,
                        status="UNCHECKED",
                        states_explored=len(seen),
                        transitions_explored=transitions,
                        max_states=max_states,
                        violated_invariant=None,
                        violation_detail=f"Exceeded max_states={max_states} before exhausting reachable graph.",
                        trace=[],
                        idealizations=list(model.idealizations or []),
                        source_tags=list(model.source_tags or []),
                    )
                seen.add(k)
                queue.append((nxt, nxt_trace))

    return ModelCheckResult(
        model=model.name,
        status="PASS",
        states_explored=len(seen),
        transitions_explored=transitions,
        max_states=max_states,
        violated_invariant=None,
        violation_detail=None,
        trace=[],
        idealizations=list(model.idealizations or []),
        source_tags=list(model.source_tags or []),
    )


def replay_traces(model: ProtocolModel, traces: list[list[dict[str, Any]]]) -> dict[str, Any]:
    """Verify recorded execution traces against the protocol model's transition relation."""
    init_keys = {model.key_fn(s) for s in model.init_states}
    replayed = 0
    disagreements: list[dict[str, Any]] = []
    actions_covered: set[str] = set()

    for t_idx, trace in enumerate(traces):
        if not trace:
            continue
        start_state = trace[0].get("state")
        if model.key_fn(start_state) not in init_keys:
            disagreements.append(
                {"trace": t_idx, "step": 0, "reason": "Initial recorded state does not match model Init."}
            )
            continue
        ok = True
        cur = start_state
        for s_idx, step in enumerate(trace[1:], start=1):
            expected_action = step.get("action")
            nxt_state = step.get("state")
            nxt_key = model.key_fn(nxt_state)
            matching = [lbl for lbl, cand in model.next_actions(cur) if model.key_fn(cand) == nxt_key]
            if not matching:
                disagreements.append(
                    {
                        "trace": t_idx,
                        "step": s_idx,
                        "action": expected_action,
                        "reason": "Observed transition is NOT permitted by model Next.",
                    }
                )
                ok = False
                break
            actions_covered.add(expected_action or matching[0])
            cur = nxt_state
        if ok:
            replayed += 1

    return {
        "model": model.name,
        "cases": len(traces),
        "replayed": replayed,
        "disagreements": len(disagreements),
        "actionsCovered": sorted(actions_covered),
        "examples": disagreements[:10],
        "status": "PASS" if disagreements == [] and replayed == len(traces) else "DIVERGENCE",
    }


def export_tla(model: ProtocolModel, out_dir: Path) -> tuple[Path, Path]:
    """Write a starter `<Model>.tla` and `MC<Model>.cfg` pair for optional TLC checking."""
    out_dir.mkdir(parents=True, exist_ok=True)
    mod = "".join(ch for ch in model.name if ch.isalnum() or ch == "_") or "Protocol"
    tla_vars = model.tla_vars or (
        sorted(model.init_states[0].keys())
        if model.init_states and isinstance(model.init_states[0], dict)
        else ["state"]
    )
    var_list = ", ".join(tla_vars)

    lines = [
        f"---- MODULE {mod} ----",
        "EXTENDS Naturals, Sequences, FiniteSets, TLC",
        "",
        "\\* Auto-generated skeleton from fvkit.protocol_trace. Replace stubs with exact actions.",
    ]
    for tag in model.source_tags or []:
        lines.append(f"\\* src: {tag}")
    for ideal in model.idealizations or []:
        lines.append(f"\\* idealization: {ideal}")
    lines.extend(
        [
            "",
            f"VARIABLES {var_list}",
            f"vars == <<{var_list}>>",
            "",
            "Init ==",
            "    TRUE \\* TODO: translate initial state predicates",
            "",
            "Next ==",
            "    UNCHANGED vars \\* TODO: translate atomic actions (split on every await/lock/IO boundary)",
            "",
            f"Spec == Init /\\ [][Next]_vars",
            "",
        ]
    )
    for inv in model.invariants:
        lines.append(f"{inv} == TRUE \\* TODO: translate invariant")
    lines.extend(["", "===="])

    tla_path = out_dir / f"{mod}.tla"
    cfg_path = out_dir / f"MC{mod}.cfg"
    tla_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    cfg_lines = ["SPECIFICATION Spec"]
    for inv in model.invariants:
        cfg_lines.append(f"INVARIANT {inv}")
    cfg_path.write_text("\n".join(cfg_lines) + "\n", encoding="utf-8")
    return tla_path, cfg_path


def format_result_markdown(res: ModelCheckResult) -> str:
    lines = [
        f"# Protocol Check: `{res.model}`",
        "",
        f"- **Status:** `{res.status}`",
        f"- **States explored:** `{res.states_explored}` · **Transitions:** `{res.transitions_explored}` (bound `{res.max_states}`)",
    ]
    if res.violated_invariant:
        lines.append(f"- **Violated invariant:** `{res.violated_invariant}` — {res.violation_detail}")
    if res.trace:
        lines.extend(["", "## Shortest Counterexample Trace", ""])
        for idx, step in enumerate(res.trace):
            lines.append(f"{idx}. **`{step['action']}`** -> `{json.dumps(step['state'], sort_keys=True)}`")
    if res.idealizations:
        lines.extend(["", "## Model Idealizations", ""])
        for i in res.idealizations:
            lines.append(f"- {i}")
    return "\n".join(lines) + "\n"


def result_to_json(res: ModelCheckResult) -> str:
    return json.dumps(asdict(res), indent=2)
