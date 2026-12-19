"""Analyst sessions: how quickly and how well a person decides the actions held for approval.

A session is a live demo (``soc demo --pause-for-approval``) in which one of us plays the analyst
and approves or rejects every held action in the console, without seeing the ground truth. The
simulation clock stops while an action waits, so the decision itself does not let the attack
advance, and response times are measured in wall-clock seconds (the pipeline log records both
clocks for every action). Approving is correct when the action targets an entity the attacker
used and was held after the attack started; rejecting is correct otherwise. An action the agent
proposes again after a rejection waits again, and each wait is a decision of its own.
"""

from __future__ import annotations

import statistics
from collections import Counter
from typing import Any

from agentic_soc.evaluation.metrics import (
    AUTOMATIC_APPROVERS,
    STAGES,
    parse_time,
    percentile,
)


def review_metrics(log: list[dict[str, Any]], truth: dict[str, Any]) -> dict[str, Any]:
    """``log``: the pipeline log of the session; ``truth``: the simulator's ground truth."""
    campaign = truth["campaign"]
    start = parse_time(campaign.get("start"))
    entities = campaign.get("entities") or {"users": [], "hosts": [], "ips": []}
    attack = set(entities["users"]) | set(entities["hosts"]) | set(entities["ips"])
    held: list[dict[str, Any]] = []
    waiting: dict[str, dict[str, Any]] = {}  # action id -> its open wait, also in ``held``
    attempts: Counter[str] = Counter()
    for entry in log:
        if entry.get("kind") != "action":
            continue
        action_id, status = entry["action_id"], entry["status"]
        if status == "pending_approval" and action_id not in waiting:
            attempts[action_id] += 1
            waiting[action_id] = {
                "action_id": action_id, "incident_id": entry.get("incident_id"), "type": entry["type"],
                "target": entry["target"], "requested_by": entry.get("requested_by"),
                "attempt": attempts[action_id],
                "held_at": parse_time(entry["time"]), "held_wall": parse_time(entry.get("wall")),
            }  # fmt: skip
            held.append(waiting[action_id])
        elif action_id in waiting and status in {"executed", "rejected"}:
            waiting.pop(action_id).update({
                "decision": "approved" if status == "executed" else "rejected",
                "decided_by": entry.get("approved_by"),
                "decided_at": parse_time(entry["time"]),
                "decided_wall": parse_time(entry.get("wall")),
            })  # fmt: skip
    actions = []
    for record in held:
        on_attack = (
            record["target"] in attack
            and start is not None
            and record["held_at"] is not None
            and record["held_at"] >= start
        )
        decision = record.get("decision")
        by_analyst = decision is not None and record.get("decided_by") not in AUTOMATIC_APPROVERS
        response_s = None
        if by_analyst and record["held_wall"] and record["decided_wall"]:
            response_s = round((record["decided_wall"] - record["held_wall"]).total_seconds(), 1)
        waited_min = None
        if decision is not None and record["held_at"] and record["decided_at"]:
            waited_min = round((record["decided_at"] - record["held_at"]).total_seconds() / 60, 1)
        actions.append({
            "action_id": record["action_id"], "incident_id": record["incident_id"], "type": record["type"],
            "target": record["target"], "attempt": record["attempt"], "on_attack": on_attack,
            "decision": decision if by_analyst else ("automatic" if decision else None),
            "correct": (decision == "approved") == on_attack if by_analyst else None,
            "response_s": response_s, "simulated_wait_min": waited_min,
        })  # fmt: skip
    decided = [a for a in actions if a["correct"] is not None]
    times = [a["response_s"] for a in decided if a["response_s"] is not None]
    reached = [stage for stage in STAGES if stage in campaign.get("stage_times", {})]
    return {
        "held": len(actions),
        "should_approve": sum(a["on_attack"] for a in actions),
        "decided": len(decided),
        "approved": sum(a["decision"] == "approved" for a in decided),
        "rejected": sum(a["decision"] == "rejected" for a in decided),
        "automatic": sum(a["decision"] == "automatic" for a in actions),
        "waiting": sum(a["decision"] is None for a in actions),
        "correct": sum(a["correct"] is True for a in decided),
        "wrong_approvals": sum(a["decision"] == "approved" and not a["on_attack"] for a in decided),
        "wrong_rejections": sum(a["decision"] == "rejected" and a["on_attack"] for a in decided),
        "response_s_median": round(statistics.median(times), 1) if times else None,
        "response_s_p95": percentile(times, 0.95),
        "response_s_max": max(times) if times else None,
        "campaign": {
            "status": campaign.get("status"),
            "stall_reason": campaign.get("stall_reason"),
            "stopped_by": campaign.get("stopped_by"),
            "furthest_stage": reached[-1] if reached else None,
            "exfil_gb": round((campaign.get("exfil_bytes") or 0) / 1e9, 3),
        },
        "actions": actions,
    }
