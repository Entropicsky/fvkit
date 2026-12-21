#!/usr/bin/env python3
"""Starter Demo 2: Multi-Actor Job Lease Double-Execution Race.

Demonstrates a classic concurrency bug that single-shot static Z3 checks miss:
- Two workers (W1, W2) claim a shared job with a lease token.
- If a worker checks the lease, pauses at an `await` (or lease expiry), and
  then commits its side effect WITHOUT fencing on the current lease token
  (`FVKIT_LEASE_FIXED=0`), both workers can commit the same job!
- Enabling optimistic lease-token fencing (`FVKIT_LEASE_FIXED=1`) proves
  `AtMostOneCommit` across all reachable interleavings.
"""

from __future__ import annotations

import os
from typing import Any

from fvkit.protocol_trace import ProtocolModel


def build_model(*, fixed: bool | None = None) -> ProtocolModel:
    if fixed is None:
        fixed = os.environ.get("FVKIT_LEASE_FIXED", "0") == "1"

    init = {
        "db_owner": None,     # None | "W1" | "W2"
        "db_token": 0,        # monotonically increasing fencing token
        "db_done": False,
        "commits": [],        # list of worker IDs that committed side effect
        "w1": "idle",         # idle | holding | checked | committed
        "w1_token": 0,
        "w2": "idle",
        "w2_token": 0,
    }

    def next_actions(s: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
        out: list[tuple[str, dict[str, Any]]] = []
        # Lease expiry can happen whenever a worker holds an uncommitted lease
        if s["db_owner"] is not None and not s["db_done"]:
            ns = dict(s, db_owner=None)
            out.append(("LeaseExpire", ns))

        for w, tok_k in (("w1", "w1_token"), ("w2", "w2_token")):
            wname = w.upper()
            phase = s[w]
            if phase == "idle" and s["db_owner"] is None and not s["db_done"]:
                nt = s["db_token"] + 1
                out.append((f"{wname}.Claim(tok={nt})", dict(s, db_owner=wname, db_token=nt, **{w: "holding", tok_k: nt})))
            elif phase == "holding":
                # Check happens before an await / external call
                if s["db_owner"] == wname and s[tok_k] == s["db_token"] and not s["db_done"]:
                    out.append((f"{wname}.CheckLeaseOk", dict(s, **{w: "checked"})))
            elif phase == "checked":
                # Commit after await: buggy version skips fencing check; fixed version fences atomically!
                if fixed:
                    if s["db_owner"] == wname and s[tok_k] == s["db_token"] and not s["db_done"]:
                        out.append(
                            (
                                f"{wname}.CommitFenced(tok={s[tok_k]})",
                                dict(s, db_done=True, commits=s["commits"] + [wname], **{w: "committed"}),
                            )
                        )
                else:
                    out.append(
                        (
                            f"{wname}.CommitUnfenced(tok={s[tok_k]})",
                            dict(s, db_done=True, commits=s["commits"] + [wname], **{w: "committed"}),
                        )
                    )
        return out

    def at_most_one_commit(s: dict[str, Any]) -> str | None:
        if len(s["commits"]) > 1:
            return f"Duplicate side-effect commit by workers {s['commits']}!"
        return None

    return ProtocolModel(
        name="JobLeaseFencing" + ("Fixed" if fixed else "Buggy"),
        init_states=[init],
        next_actions=next_actions,
        invariants={"AtMostOneCommit": at_most_one_commit},
        source_tags=["starter-demo/concurrency/demo_lease_protocol.py:build_model"],
        idealizations=["Bounded to 2 workers and 1 job; lease expiry modeled non-deterministically."],
        tla_vars=sorted(init.keys()),
    )
