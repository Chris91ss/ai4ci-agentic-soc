"""Evaluation harness: run metrics, aggregation, paired Wilcoxon tests and the report."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from agentic_soc.evaluation import STAGES, aggregate, compare, render, review_metrics, run_metrics
from agentic_soc.evaluation.e2e import RunSpec, compare_pairs, seed_start, specs_for
from agentic_soc.evaluation.metrics import percentile, prf, stopped_by_approved_action
from agentic_soc.simulator.calibration import load_calibration

START = datetime(2026, 3, 16, 10, tzinfo=UTC)


def _outcome(actions: list[SimpleNamespace]) -> SimpleNamespace:
    """The parts of a RunOutcome that run_metrics reads, for a campaign starting at START."""
    campaign = {
        "start": START.isoformat(),
        "status": "stalled",
        "exfil_bytes": 0,
        "stage_times": {
            "spray": START.isoformat(),
            "initial_access": (START + timedelta(hours=1)).isoformat(),
        },
        "entities": {"users": ["alice"], "hosts": ["WS-0001"], "ips": ["203.0.113.9"]},
    }
    pipeline = SimpleNamespace(
        store=SimpleNamespace(list_alerts=lambda **_: []),
        actions=SimpleNamespace(actions={a.action_id: a for a in actions}),
        correlation=SimpleNamespace(incidents={}, alert_incident={}),
        cfg=SimpleNamespace(mode="detectors", auto_approve=True, approval_delay_s=0.0),
        stats={"events": 100},
        decisions=[],
        log=[],
    )
    return SimpleNamespace(truth={"campaign": campaign, "run": {"seed": 1}}, pipeline=pipeline)


def _action(target: str, at: datetime, status: str = "executed", **fields) -> SimpleNamespace:
    action = {"action_id": f"A-{target}-{at:%H%M}", "type": "revoke_sessions", "target": target,
              "status": status, "executed_at": at, "requested_by": "playbook", "approved_by": "policy:auto"}  # fmt: skip
    return SimpleNamespace(**(action | fields))


def test_containment_counts_only_after_the_campaign_started() -> None:
    early = _action("alice", START - timedelta(hours=2))  # the future victim, before the attack
    row = run_metrics(_outcome([early]), set())
    assert row["false_containments"] == 1 and not row["contained"] and row["mttc_min"] is None

    late = _action("alice", START + timedelta(minutes=30))
    bystander = _action("bob", START + timedelta(minutes=5))
    pending = _action("WS-0001", START + timedelta(minutes=1), status="pending_approval")
    row = run_metrics(_outcome([early, late, bystander, pending]), set())
    assert row["contained"] and row["mttc_min"] == 30.0
    assert row["actions_executed"] == 3 and row["actions_on_attack"] == 1
    assert row["false_containments"] == 2
    assert row["furthest_stage"] == "initial_access" and row["furthest_stage_index"] == 2
    assert row["stopped_before_exfiltration"]


def test_approvals_count_the_actions_that_waited_for_an_analyst() -> None:
    at = START + timedelta(minutes=20)
    actions = [
        _action("WS-0001", at, type="isolate_host"),  # high impact, approved at once by the gate
        _action("alice", at),  # low impact: runs at once without an approval
        _action(
            "203.0.113.9", at, type="block_ip", approved_by="auto-analyst"
        ),  # over the hourly limit
        _action("WS-0002", at, type="isolate_host", status="pending_approval", approved_by=None),
        _action("bob", at, type="disable_account", status="denied", approved_by=None),
        _action("WS-0003", at, type="isolate_host", requested_by="analyst", approved_by="analyst"),
    ]
    approvals = run_metrics(_outcome(actions), set())["approvals"]
    assert (approvals["needed"], approvals["approved"], approvals["waiting"]) == (3, 2, 1)
    assert approvals["approved_on_attack"] == 2 and approvals["approval"] == "automatic"
    assert approvals["by_type"] == {"isolate_host": 1, "block_ip": 1}


def test_what_stopped_the_attack() -> None:
    assert stopped_by_approved_action(
        {"stopped_by": ["isolate_host"], "campaign_status": "stalled"}
    )
    assert stopped_by_approved_action({"stopped_by": ["block_ip", "revoke_sessions"]}) is False
    # Runs recorded before the simulator listed the actions: the stall reason names most of them.
    isolated = {"stall_reason": "foothold WS-0187 isolated before credential_access"}
    assert stopped_by_approved_action(isolated) is True
    assert stopped_by_approved_action({"stall_reason": "C2 infrastructure blocked"}) is False
    revoked_or_disabled = {"stall_reason": "no usable compromised account before discovery"}
    assert stopped_by_approved_action(revoked_or_disabled) is None


def test_review_scores_the_analysts_decisions() -> None:
    wall = datetime(2026, 12, 20, 14, tzinfo=UTC)

    def entry(action_id, target, status, minute, second, kind="isolate_host", by=None):
        return {"kind": "action", "action_id": action_id, "incident_id": "INC-1", "type": kind,
                "target": target, "status": status, "requested_by": "agent", "approved_by": by,
                "time": (START + timedelta(minutes=minute)).isoformat(),
                "wall": (wall + timedelta(seconds=second)).isoformat()}  # fmt: skip

    log = [
        entry("A1", "WS-0001", "pending_approval", 10, 0),  # the foothold: approved, correct
        entry("A1", "WS-0001", "executed", 10, 40, by="ana"),
        entry("A2", "WS-0042", "pending_approval", 11, 50),  # a bystander approved: wrong
        entry("A2", "WS-0042", "executed", 11, 70, by="ana"),
        entry(
            "A3", "alice", "pending_approval", 12, 80, kind="disable_account"
        ),  # the victim rejected
        entry("A3", "alice", "rejected", 12, 110, kind="disable_account", by="ana"),
        entry("A4", "WS-0099", "pending_approval", 13, 120),  # a bystander rejected: correct
        entry("A4", "WS-0099", "rejected", 13, 150, by="ana"),
        entry("A5", "203.0.113.9", "pending_approval", 14, 160, kind="block_ip"),  # never decided
        # The agent asks again for the foothold's isolation after a rejection: a second decision.
        entry("A6", "WS-0001", "pending_approval", 15, 200),
        entry("A6", "WS-0001", "rejected", 15, 210, by="ana"),
        entry("A6", "WS-0001", "pending_approval", 16, 220),
        entry("A6", "WS-0001", "executed", 16, 250, by="ana"),
    ]
    truth = _outcome([]).truth
    review = review_metrics(log, truth)
    assert (review["held"], review["decided"], review["waiting"]) == (7, 6, 1)
    assert (review["approved"], review["rejected"], review["should_approve"]) == (3, 3, 5)
    assert (review["correct"], review["wrong_approvals"], review["wrong_rejections"]) == (3, 1, 2)
    assert [a["attempt"] for a in review["actions"] if a["action_id"] == "A6"] == [1, 2]
    assert review["response_s_median"] == 30.0 and review["response_s_max"] == 40.0
    assert review["campaign"]["furthest_stage"] == "initial_access"


def test_review_cli_scores_a_session_from_the_demo_directory(tmp_path) -> None:
    import json

    from typer.testing import CliRunner

    from agentic_soc.cli import app

    run, out = tmp_path / "demo", tmp_path / "evaluation"
    run.mkdir()
    wall = datetime(2026, 12, 20, 14, tzinfo=UTC)
    held = {"kind": "action", "action_id": "A1", "incident_id": "INC-1", "type": "isolate_host",
            "target": "WS-0001", "requested_by": "agent", "time": START + timedelta(minutes=10)}  # fmt: skip
    approved = {"status": "executed", "approved_by": "ana", "wall": wall + timedelta(seconds=25)}
    log = [held | {"status": "pending_approval", "wall": wall}, held | approved]
    # Written the way the demo writes its run directory (datetimes as str).
    (run / "log.jsonl").write_text("".join(json.dumps(e, default=str) + "\n" for e in log))
    (run / "truth.json").write_text(json.dumps(_outcome([]).truth))
    summary = {"seed": 601, "mode": "agent", "llm": "scripted", "pause_for_approval": True,
               "hold_all": True}  # fmt: skip
    (run / "summary.json").write_text(json.dumps(summary))
    args = ["evaluate", "review", "--name", "ana-1", "--analyst", "ana", "--run", str(run)]
    result = CliRunner().invoke(app, [*args, "--out", str(out)])
    assert result.exit_code == 0, result.output
    (session,) = json.loads((out / "results.json").read_text())["review"]["sessions"]
    assert (session["seed"], session["correct"], session["response_s_median"]) == (601, 1, 25.0)
    assert (session["mode"], session["hold_all"]) == ("agent", True)
    row = "| ana-1 | ana | 601 | Agent (scripted analyst) + M1-M3 | all | 1 |"
    assert row in (out / "README.md").read_text()


def test_decisions_on_merged_incidents_count_for_the_survivor() -> None:
    outcome = _outcome([])
    pipeline = outcome.pipeline
    hostile = {"alert_id": "AL-1", "event_ids": ["ev-1"], "created_at": START + timedelta(minutes=12),
               "model_version": "M1-ip", "detector": "M1"}  # fmt: skip
    pipeline.store = SimpleNamespace(list_alerts=lambda **_: [hostile])
    survivor = SimpleNamespace(incident_id="INC-2", alerts={"AL-1": object()})
    pipeline.correlation = SimpleNamespace(
        incidents={"INC-2": survivor}, alert_incident={"AL-1": "INC-2"}
    )
    pipeline.cfg.mode = "agent"
    pipeline.log = [{"kind": "merge", "incident_id": "INC-2", "merged": "INC-3"},
                    {"kind": "merge", "incident_id": "INC-3", "merged": "INC-4"}]  # fmt: skip

    def decision(incident_id: str, verdict: str) -> dict:
        return {"incident_id": incident_id, "decided_by": "agent", "verdict": verdict,
                "latency_s": 60.0, "decision": {}}  # fmt: skip

    pipeline.decisions = [decision("INC-4", "malicious")]  # absorbed twice, into INC-3 then INC-2
    verdict = run_metrics(outcome, {"ev-1"})["agent"]["verdict"]
    assert (verdict["tp"], verdict["fp"], verdict["fn"]) == (1, 0, 0)
    pipeline.decisions.append(decision("INC-2", "suspicious"))  # the survivor's later decision wins
    verdict = run_metrics(outcome, {"ev-1"})["agent"]["verdict"]
    assert (verdict["tp"], verdict["fp"], verdict["fn"]) == (0, 0, 1)


def test_run_metrics_on_the_closed_loop(agent_run) -> None:
    row = run_metrics(agent_run, agent_run.simulator.labels.malicious_ids())
    assert row["mode"] == "agent" and row["furthest_stage"] in STAGES
    assert row["detected"] and row["mttd_min"] >= 0
    assert row["actions_executed"] == row["actions_on_attack"] + row["false_containments"]
    assert row["mttc_min"] is None or row["mttc_min"] >= 0
    assert 0 < row["incidents"] <= row["alerts"]
    agent = row["agent"]
    assert agent["decisions"] > 0 and agent["verdict"]["tp"] + agent["verdict"]["fn"] > 0
    assert agent["latency_mean_s"] > 0


def _row(config: str, seed: int, **values) -> dict:
    row = {
        "config": config, "seed": seed, "furthest_stage": "discovery", "furthest_stage_index": 3,
        "detected": True, "mttd_min": 10.0, "contained": True, "mttc_min": 20.0,
        "stopped_before_exfiltration": True, "exfil_gb": 0.0, "false_containments": 0,
        "actions_executed": 2, "alerts": 100, "incidents": 10, "alert_reduction": 0.9, "wall_s": 60.0,
    }  # fmt: skip
    return row | values


def test_aggregate_and_paired_tests() -> None:
    rows = [_row("agent", s) for s in range(8)]
    rows += [
        _row("detectors", s, false_containments=3 + s % 2, mttc_min=12.0 + s) for s in range(8)
    ]
    rows.append({"config": "detectors", "seed": 99, "error": "boom"})
    summary = aggregate(rows)
    assert summary["agent"]["runs"] == 8 and summary["detectors"]["runs"] == 8
    assert summary["agent"]["false_containments_total"] == 0
    assert summary["detectors"]["false_containments_mean"] == 3.5
    assert summary["agent"]["stopped_before_exfiltration"] == 1.0
    assert summary["agent"]["furthest_stage"] == {"discovery": 8}

    tests = compare(rows)["agent_vs_detectors"]
    assert tests["false_containments"]["n"] == 8
    assert tests["false_containments"]["median_difference"] == -3.5
    assert tests["false_containments"]["p_value"] < 0.05
    assert tests["exfil_gb"]["p_value"] is None  # no differences at all


def test_report_renders_every_section() -> None:
    rows = [_row("agent", s) for s in range(3)] + [_row("rules", s) for s in range(3)]
    results = {
        "generated": "now",
        "e2e": {"runs": rows, "summary": aggregate(rows), "tests": compare(rows)},
    }
    text = render(results)
    assert "# " in text and "results.json" in text
    assert "Agent" in text and "rules" in text.lower()
    assert "approved automatically and at once" in text and "## Human review" not in text
    delayed = [_row("agent+delay15", s, furthest_stage_index=5) for s in range(3)]
    results["approval_delay"] = {
        "runs": delayed,
        "summary": aggregate(rows[:3] + delayed),
        "tests": {},
    }
    text = render(results)
    # Results that depend on the analyst get their own section, after the automatic ones.
    assert text.index("## End to end") < text.index("## Human review")
    assert "after 15 min" in text and "No sessions recorded yet" in text
    local = [_row("agent:gpt-oss:20b", s, false_containments=s) for s in range(6)]
    scripted = [_row("agent", s) for s in range(6)]
    pairs = [("agent", "agent:gpt-oss:20b")]
    results["llm"] = {"runs": local, "summary": aggregate(local + scripted),
                      "tests": compare_pairs(local + scripted, pairs)}  # fmt: skip
    text = render(results)
    assert "| agent vs agent:gpt-oss:20b | false_containments | 6 |" in text
    second = [_row(c, s, furthest_stage="collection") for c in ("agent", "rules") for s in range(3)]
    results["campaign_b"] = {"runs": second, "summary": aggregate(second), "tests": {}}
    fitted = load_calibration().model_dump() | {"source": "fitted on LANL", "mobile_share": 0.4}
    results["calibration"] = {
        "name": "fitted",
        "parameters": {"default": load_calibration().model_dump(), "fitted": fitted},
        "models": {"kinds": {}},
        "e2e": {"runs": rows, "summary": aggregate(rows), "tests": {}},
    }
    text = render(results)
    assert "## Second campaign (generalisation)" in text and "| collection |" in text
    assert "| Rules + playbooks | 3 |" in text  # all three runs reached collection
    assert "## Fitted calibration" in text and "| Mobile share of sign-ins |" in text
    assert "40.00%" in text and "| Agent (scripted analyst) + M1-M3 | fitted |" in text
    ablated = [_row("agent+noscoring", s, false_containments=1) for s in range(6)]
    results["ablations"] = {"runs": ablated, "summary": aggregate(ablated + scripted),
                            "tests": compare_pairs(ablated + scripted, [("agent", "agent+noscoring")])}  # fmt: skip
    text = render(results)
    assert "### Ablations of the agent" in text
    assert "| agent vs agent+noscoring | false_containments | 6 | -1.00 |" in text


def test_approval_options_name_the_configuration() -> None:
    delayed, never = specs_for(["agent+delay15", "detectors+noanalyst"], [401])
    assert (delayed.label, delayed.approval_delay_min) == ("agent+delay15", 15.0)
    assert (never.label, never.approval_delay_min) == ("detectors+noanalyst", None)
    assert RunSpec(mode="agent", seed=1).label == "agent"  # approvals at once keep the old names
    with pytest.raises(ValueError, match="unknown option"):
        specs_for(["agent+delay"], [401])


def test_seeds_start_on_successive_mondays() -> None:
    specs = specs_for(["agent", "rules"], [401, 402], hours=24)
    assert [s.name for s in specs] == [
        "agent-seed401",
        "rules-seed401",
        "agent-seed402",
        "rules-seed402",
    ]
    starts = [datetime.fromisoformat(seed_start(i)) for i in range(3)]
    assert all(t.weekday() == 0 for t in starts) and starts[1] - starts[0] == timedelta(days=7)
    assert (
        RunSpec(mode="agent", seed=1, llm="ollama:gpt-oss:20b", retrain_on_drift=True).label
        == "agent:gpt-oss:20b+retrain"
    )


def test_metric_helpers() -> None:
    assert percentile([], 0.5) is None
    assert percentile([1, 2, 3, 4, 5], 0.95) == 5
    assert prf(0, 0, 0)["f1"] is None
    assert prf(3, 1, 1)["f1"] == pytest.approx(0.75)


def test_a_seed_runs_in_its_own_week() -> None:
    (alone,) = specs_for(["agent"], [403])
    assert alone.start == seed_start(2)  # as when all ten seeds run together


def test_ablations_set_their_switches() -> None:
    quoting, scoring = specs_for(
        ["agent+noquote", "agent+noscoring"], [401], llm="ollama:gpt-oss:20b"
    )
    assert (quoting.label, quoting.no_quoting) == ("agent:gpt-oss:20b+noquote", True)
    assert (scoring.label, scoring.no_scoring) == ("agent:gpt-oss:20b+noscoring", True)
