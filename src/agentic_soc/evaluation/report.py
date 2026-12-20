"""Render the evaluation results (results.json) as a Markdown report."""

from __future__ import annotations

import json
import statistics
from pathlib import Path
from typing import Any

from agentic_soc.evaluation.e2e import approval_key
from agentic_soc.evaluation.metrics import STAGES, stopped_by_approved_action

CONFIG_NAMES = {
    "agent": "Agent (scripted analyst) + M1-M3",
    "detectors": "Detectors M1-M3 + playbooks",
    "rules": "Rules + playbooks",
    "agent+retrain": "Agent, M1 retrained on drift",
}

AUTOMATIC = (
    "There is no analyst in these runs. Every action that needs an analyst's approval (disabling an "
    "account, isolating a host, and any action over the limit of 12 automatic actions an hour) was "
    "approved automatically and at once, so these results do not measure analyst decisions or response "
    "time. Those are under [Human review](#human-review)."
)


def _name(config: str) -> str:
    if config in CONFIG_NAMES:
        return CONFIG_NAMES[config]
    base, *flags = config.split("+")
    name = (
        f"Agent ({base.split(':', 1)[1]}) + M1-M3"
        if base.startswith("agent:")
        else CONFIG_NAMES.get(base, base)
    )
    if "retrain" in flags:
        name += ", M1 retrained on drift"
    if "verifier" in flags:
        name += ", evidence verifier"
    if "fastblock" in flags:
        name += ", spray blocked before triage"
    if "noquote" in flags:
        name += ", without quoting"
    if "noscoring" in flags:
        name += ", without scoring tools"
    return name


def _approval(config: str) -> str:
    """When held actions were approved in a configuration's runs."""
    for flag in config.split("+")[1:]:
        if flag.startswith("delay"):
            return f"after {flag.removeprefix('delay')} min"
        if flag == "noanalyst":
            return "never (no analyst)"
    return "at once"


def _fmt(value: Any, digits: int = 1, pct: bool = False) -> str:
    if value is None:
        return "–"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if pct:
        return f"{value * 100:.0f}%"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def _table(header: list[str], rows: list[list[str]]) -> str:
    out = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    out += ["| " + " | ".join(row) + " |" for row in rows]
    return "\n".join(out)


def _models(models: dict[str, Any]) -> str:
    rows = []
    for kind, m in models["kinds"].items():
        rows.append([kind, str(m["rows"]), str(m["positives"]), _fmt(m["pr_auc"], 3), _fmt(m["roc_auc"], 3),
                     _fmt(m["recall_at_1pct_fpr"], 3), _fmt(m["recall_at_threshold"], 3),
                     _fmt(m["false_positives_per_day"], 1), _fmt(m["precision_at_threshold"], 3)])  # fmt: skip
    table = _table(["Detector", "Windows", "Attack windows", "PR-AUC", "ROC-AUC", "Recall @1% FPR",
                    "Recall @threshold", "FP / day", "Precision"], rows)  # fmt: skip
    delays = []
    for kind, m in models["kinds"].items():
        for stage, values in m["detection_delay_min"].items():
            delays.append([kind, stage, ", ".join(_fmt(v) for v in values)])
    return (
        f"Held-out test weeks {', '.join(models['test_runs'])} ({models['test_days']} days), scored by the "
        "promoted models at their operating thresholds.\n\n"
        + table
        + "\n\nDetection delay: minutes from the start of an attack stage (ground truth) to the end of "
        "the first alerting window covering it, per test week.\n\n"
        + _table(["Detector", "Stage", "Delay (min)"], delays)
    )


def _m3_variants(m3: dict[str, Any]) -> str:
    rows = []
    for v in m3["variants"]:
        t = v["test"]
        rows.append([v["name"], v["parameter"] or "–", _fmt(v["validation_pr_auc"], 3), str(v["validation_false_positives"]),
                     _fmt(t["pr_auc"], 3), _fmt(t["recall_at_threshold"], 3), _fmt(t["false_positives_per_day"], 1),
                     _fmt(t["precision_at_threshold"], 3)])  # fmt: skip
    header = ["Variant", "Parameter", "Validation PR-AUC", "Validation FP", "Test PR-AUC",
              "Test recall @threshold", "Test FP / day", "Test precision"]  # fmt: skip
    intro = (
        "M3 scores a host window only by how rare its process launches are. Its rows also carry nine window "
        "features that the score does not use, such as command-line length, encoded commands and LOLBins. "
        "Each variant adds them in one way. Its parameter is chosen on the validation week "
        f"({m3['positives']['validation']} attack windows) and its threshold is set at M3's false positive rate "
        f"on the benign validation windows. The test weeks ({m3['positives']['test']} attack windows) only "
        "report the result."
    )
    return intro + "\n\n" + _table(header, rows)


def _spread(values: list[Any], digits: int) -> str:
    known = sorted(v for v in values if v is not None)
    if not known:
        return "–"
    low, high = _fmt(float(known[0]), digits), _fmt(float(known[-1]), digits)
    return low if low == high else f"{low}-{high}"


def _deeplog(d: dict[str, Any]) -> str:
    t = d["training"]
    seeds = t["seeds"]
    rows = []
    for v in d["variants"]:
        r = v["test"]
        rows.append([v["name"], v["parameter"] or "–", _fmt(v["validation_pr_auc"], 3), str(v["validation_false_positives"]),
                     _fmt(r["pr_auc"], 3), _spread([s["test_pr_auc"] for s in v["seeds"]], 3),
                     _fmt(r["recall_at_threshold"], 3), _fmt(r["false_positives_per_day"], 1),
                     _spread([s["false_positives_per_day"] for s in v["seeds"]], 1), _fmt(r["precision_at_threshold"], 3),
                     ", ".join(_fmt(m) for m in v["first_alert_min"].values())])  # fmt: skip
    header = ["Model and rule", "Parameter", "Validation PR-AUC", "Validation FP", "Test PR-AUC",
              f"Test PR-AUC, {len(seeds)} seeds", "Test recall @threshold", "Test FP / day",
              f"Test FP / day, {len(seeds)} seeds", "Test precision", "First alert (min)"]  # fmt: skip
    unknown = d["unknown_launches"]["test"]
    first = t["models"][str(seeds[0])]
    seconds = statistics.mean(m["seconds"] for run in t["models"].values() for m in run.values())
    predicted = d["next_launch_predicted"]["plain"]
    intro = (
        "DeepLog (Du et al., CCS 2017) is an LSTM that learns from normal logs which key usually comes next. "
        "It flags an entry whose key is not among the g likeliest. Here a key is a process launch, parent and "
        f"child, and a sequence is the launches on one host. The LSTM has {t['layers']} layers of {t['hidden']} "
        f"units and sees the {t['history']} launches before each one. Like M3's counts, it learns from the benign "
        f"history week: {t['launches']:,} launches of {t['keys']} keys, for {t['epochs']} epochs. In the test "
        f"weeks {unknown['launches']} launches had a key it never saw, "
        f"{'all' if unknown['attack'] == unknown['launches'] else unknown['attack']} of them the attacker's.\n\n"
        "A window is scored from its launches, each key once: by how many are outside the top g, the paper's "
        "rule, or by their surprisal above a floor, the sum M3 makes with its own probability. DeepLog does not "
        "know the host's peer group, which M3 uses, so a second LSTM also gets it. As for M3's variants, the "
        f"parameter is chosen on the validation week ({d['positives']['validation']} attack windows) and the "
        "threshold is set at M3's false positive rate on the benign validation windows. The test weeks "
        f"({d['positives']['test']} attack windows) only report the result. The table is for seed {seeds[0]}. "
        f"The columns for {len(seeds)} seeds give the range over seeds {', '.join(map(str, seeds))}, each with "
        "its own parameter. The first alert is in minutes after the attack began, in each test week."
    )
    notes = (
        f"On the test weeks the LSTM's first guess was the next launch {predicted['top_1'] * 100:.0f}% of the "
        f"time, and the next launch was among its 9 likeliest {predicted['top_9'] * 100:.0f}% of the time. Each "
        f"LSTM has about {first['plain']['parameters'] // 1000}k parameters and trained in {seconds:.0f} s on "
        "one CPU thread."
    )
    return intro + "\n\n" + _table(header, rows) + "\n\n" + notes


def _e2e(summary: dict[str, Any], order: list[str]) -> str:
    header = ["Configuration", "Runs", "Detected", "MTTD (min, median)", "Contained", "MTTC (min, median)",
              "Stopped before exfiltration", "Exfiltrated (GB, mean)", "Furthest stage (mean of 9)",
              "False containments (mean)", "Runs without false containment", "Alerts (mean)",
              "Incidents (mean)", "Alert reduction"]  # fmt: skip
    rows = []
    for config in order:
        s = summary.get(config)
        if not s:
            continue
        rows.append([_name(config), str(s["runs"]), _fmt(s["detected"], pct=True), _fmt(s["mttd_min_median"]),
                     _fmt(s["contained"], pct=True), _fmt(s["mttc_min_median"]),
                     _fmt(s["stopped_before_exfiltration"], pct=True), _fmt(s["exfil_gb_mean"], 2),
                     _fmt(s["furthest_stage_mean"]), _fmt(s["false_containments_mean"]),
                     _fmt(s["runs_without_false_containment"], pct=True), _fmt(s["alerts_mean"], 0),
                     _fmt(s["incidents_mean"], 0), _fmt(s["alert_reduction_mean"], 3)])  # fmt: skip
    return _table(header, rows)


def _tests(tests: dict[str, Any]) -> str:
    rows = []
    for pair, metrics in tests.items():
        for metric, t in metrics.items():
            rows.append([pair.replace("_vs_", " vs "), metric, str(t["n"]), _fmt(t["median_difference"], 2),
                         _fmt(t["p_value"], 4)])  # fmt: skip
    return _table(["Comparison", "Metric", "Paired runs", "Median difference", "Wilcoxon p"], rows)


def _agent(summary: dict[str, Any]) -> str:
    rows = []
    for config, s in summary.items():
        a = s.get("agent")
        if not a:
            continue
        v = a["verdict"]
        rows.append([_name(config), str(a["decisions"]), _fmt(v["precision"], 3), _fmt(v["recall"], 3), _fmt(v["f1"], 3),
                     f"{a['attack_incidents_flagged']}/{a['attack_incidents_decided']}",
                     _fmt(a["action_correctness_mean"], 3), _fmt(a["invalid_tool_call_rate"], 4),
                     _fmt(a["latency_mean_s"]), _fmt(a["latency_p95_s"]), str(a["timeouts"]),
                     str(a["escalated_dismissals"])])  # fmt: skip
    return _table(["Configuration", "Decisions", "Verdict precision", "Verdict recall", "Verdict F1",
                   "Attack incidents flagged", "Action correctness", "Invalid tool calls", "Latency mean (s)",
                   "Latency p95 (s)", "Timeouts", "Escalated dismissals"], rows)  # fmt: skip


def _s1(runs: list[dict[str, Any]]) -> str:
    rows = []
    for r in sorted(runs, key=lambda r: (r["config"], r["seed"])):
        d = r.get("drift") or {}
        rows.append([_name(r["config"]), str(r["seed"]), _fmt(d.get("alarm_delay_h")),
                     f"{_fmt(d.get('false_alerts_per_h_before'), 2)} / {_fmt(d.get('false_alerts_per_busy_h_before'), 2)}",
                     _fmt(d.get("false_alerts_per_h_first_6h"), 2),
                     f"{_fmt(d.get('false_alerts_per_h_next_day'), 2)} ({_fmt(d.get('next_day_vs_before'))}x)",
                     _fmt(d.get("recovery_h")),
                     str(len(d.get("retrains", []))), str(r["false_containments"]),
                     r["furthest_stage"] or "–", _fmt(r["exfil_gb"], 2)])  # fmt: skip
    return _table(["Configuration", "Seed", "Alarm after (h)", "False M1 alerts/h before (all / busy hours)", "…first 6 h",
                   "…next day", "Recovered after (h)", "Retrainings", "False containments", "Furthest stage",
                   "Exfiltrated (GB)"], rows)  # fmt: skip


def _s2(variants: list[dict[str, Any]]) -> str:
    rows = []
    for v in variants:
        for phase in ("before", "burst", "after"):
            p = v["phases"].get(phase)
            if not p:
                continue
            rows.append([f"LLM ×{v['llm_slowdown']:g} in burst", phase, _fmt(p["events_per_wall_s"], 0),
                         _fmt(p["stream_lag_s_p50"], 0), _fmt(p["stream_lag_s_p95"], 0),
                         _fmt(p["stream_lag_wall_s_p95"], 2), str(p["consumer_lag_max"]), str(p["agent_queue_max"])])  # fmt: skip
    table = _table(["Variant", "Phase", "Events consumed / wall s", "Stream lag p50 (sim s)", "Stream lag p95 (sim s)",
                    "Stream lag p95 (wall s)", "Consumer lag max (msgs)", "Agent queue max"], rows)  # fmt: skip
    shed = _table(["Variant", "Event rate in burst", "Routes (agent / playbook)", "Shed to playbooks", "Agent timeouts",
                   "Breaker trips", "Decisions (agent / playbook)", "Approved automatically", "Campaign"],
                  [[f"LLM ×{v['llm_slowdown']:g} in burst", f"×{_fmt(v['event_rate_multiplier'])}",
                    f"{v['routes'].get('agent', 0)} / {v['routes'].get('playbook', 0)}", str(v["shed_to_playbooks"]),
                    str(v["agent_timeouts"]), str(v["breaker_trips"]),
                    f"{v['decisions'].get('agent', 0)} / {v['decisions'].get('playbook', 0)}",
                    str(v["approvals"]["approved"]) if v.get("approvals") else "–",
                    f"{v['campaign']['status']}{' (' + v['campaign']['stall_reason'] + ')' if v['campaign'].get('stall_reason') else ''}"]
                   for v in variants])  # fmt: skip
    return table + "\n\n" + shed


def _approvals(runs: list[dict[str, Any]], order: list[str]) -> str:
    """What the automatic approvals did in each configuration's runs."""
    rows = []
    for config in order:
        rs = [r for r in runs if r.get("config") == config and "error" not in r]
        if not rs:
            continue
        counted = [r["approvals"] for r in rs if r.get("approvals")]
        stopped = [stopped_by_approved_action(r) for r in rs]
        unknown = sum(s is None for s in stopped)
        types: dict[str, int] = {}
        for a in counted:
            for kind, n in a["by_type"].items():
                types[kind] = types.get(kind, 0) + n
        rows.append([_name(config), str(len(rs)),
                     _fmt(statistics.fmean(a["needed"] for a in counted)) if counted else "–",
                     str(sum(a["approved"] for a in counted)) if counted else "–",
                     ", ".join(f"{k} {v}" for k, v in sorted(types.items())) or "–",
                     str(sum(a["approved_on_attack"] for a in counted)) if counted else "–",
                     f"{sum(s is True for s in stopped)} of {len(rs)}"
                     + (f" ({unknown} unknown)" if unknown else "")])  # fmt: skip
    return _table(["Configuration", "Runs", "Actions needing approval (mean per run)", "Approved automatically",
                   "By type", "…on the attacker", "Attacks stopped by an action that needs approval"], rows)  # fmt: skip


def _approval_delay(delays: dict[str, Any]) -> str:
    summary = delays["summary"]
    rows = []
    for config in sorted(summary, key=approval_key):
        s = summary[config]
        a = s.get("approvals") or {}
        rows.append([_name(config), _approval(config), str(s["runs"]), _fmt(s["stopped_before_exfiltration"], pct=True),
                     _fmt(s["mttc_min_median"]), _fmt(s["furthest_stage_mean"]), _fmt(s["exfil_gb_mean"], 2),
                     _fmt(s["false_containments_mean"]), _fmt(a.get("needed_mean")), _fmt(a.get("waiting_mean"))])  # fmt: skip
    table = _table(["Configuration", "Held actions approved", "Runs", "Stopped before exfiltration",
                    "MTTC (min, median)", "Furthest stage (mean of 9)", "Exfiltrated (GB, mean)",
                    "False containments (mean)", "Actions needing approval (mean)",
                    "Still waiting at the end (mean)"], rows)  # fmt: skip
    text = (
        "The same seeds as the end-to-end runs. No one decides here either: a stand-in approves every held "
        "action a fixed time after it was held, or never, as if no analyst were on duty. This shows what the "
        "analyst's response time costs, not whether the analyst decides well."
    )
    out = text + "\n\n" + table
    if delays.get("tests"):
        out += (
            "\n\nPaired comparisons with the same configuration when held actions are approved at once "
            "(Wilcoxon signed-rank, median difference: at once minus the delay):\n\n"
            + _tests(
                dict(
                    sorted(
                        delays["tests"].items(),
                        key=lambda kv: approval_key(kv[0].split("_vs_")[-1]),
                    )
                )
            )
        )
    return out


def _outcome(campaign: dict[str, Any]) -> str:
    if campaign.get("stall_reason"):
        return f"{campaign['status']} ({campaign['stall_reason']})"
    if campaign["status"] == "completed":
        return f"completed ({campaign.get('exfil_gb') or 0:.1f} GB exfiltrated)"
    return str(campaign["status"])


def _review(review: dict[str, Any]) -> str:
    sessions = review.get("sessions") or []
    if not sessions:
        return (
            "No sessions recorded yet. A session is a live demo (`soc demo --pause-for-approval --hold-all`) "
            "in which one of us is the analyst and decides every held action in the console without seeing "
            "the ground truth; `soc evaluate review` then scores the decisions against it."
        )
    rows = []
    for s in sessions:
        c = s["campaign"]
        llm = s.get("llm")
        config = "agent" if llm in (None, "scripted") else f"agent:{llm.split(':', 1)[-1]}"
        mode = s.get("mode")
        rows.append([s["name"], s.get("analyst") or "–", str(s.get("seed") or "–"),
                     _name(config if mode == "agent" else mode) if mode else "–",
                     "all" if s.get("hold_all") else "high impact", str(s["held"]),
                     str(s["approved"]), str(s["rejected"]), str(s["waiting"]),
                     f"{s['correct']}/{s['decided']}", str(s["wrong_approvals"]), str(s["wrong_rejections"]),
                     _fmt(s["response_s_median"], 0), _fmt(s["response_s_p95"], 0),
                     _outcome(c)])  # fmt: skip
    table = _table(["Session", "Analyst", "Seed", "Configuration", "Actions that wait", "Held actions",
                    "Approved", "Rejected", "Not decided",
                    "Correct decisions", "Wrong approvals", "Wrong rejections", "Response time median (s)",
                    "Response time p95 (s)", "Campaign"], rows)  # fmt: skip
    return (
        "Live demo sessions in which one of us was the analyst. The simulation clock stops while an action "
        "waits for approval, so the attack does not advance during the decision; response times are wall-clock "
        "seconds. A decision is correct when the analyst approves an action on an entity the attacker used "
        "after the attack started and rejects any other; an action the agent asks for again after a rejection "
        "is a new decision. Under the normal rules only high-impact actions wait for the analyst; with "
        "`--hold-all` every action does.\n\n" + table
    )


def _stages(summary: dict[str, Any], order: list[str]) -> str:
    """How far the attacker got in each configuration's runs."""
    stages = [
        st for st in STAGES if any(st in (summary[c].get("furthest_stage") or {}) for c in order)
    ]
    rows = [[_name(c)] + [str((summary[c].get("furthest_stage") or {}).get(st, 0)) for st in stages]
            for c in order]  # fmt: skip
    return _table(["Configuration", *[st.replace("_", " ") for st in stages]], rows)


def _campaign_b(campaign: dict[str, Any]) -> str:
    summary = campaign["summary"]
    order = [c for c in ("agent", "detectors", "rules") if c in summary]
    order += [c for c in summary if c not in order]
    parts = [
        "The second campaign (CAMP-2, `config/scenarios/campaign-b.yaml`): a spearphishing link to a ZIP "
        "on Google Drive, a shortcut that starts an implant and a scheduled task, C2 through the Google "
        "Sheets API, ProcDump of LSASS, WMI lateral movement, WinRAR and an rclone upload to Google Drive. "
        "There is no password spray or VPN sign-in, and the policy gate never blocks Google addresses. "
        "The detectors, the playbooks, the rules and the scripted analyst are the ones built for the first "
        "campaign, unchanged. Same seeds and weeks as the end-to-end runs; the attack starts on Tuesday "
        "morning instead of Monday evening.",
        "",
        AUTOMATIC,
        "",
        _e2e(summary, order),
        "",
        "Furthest attack stage reached (runs):",
        "",
        _stages(summary, order),
        "",
        "Approvals in these runs:",
        "",
        _approvals(campaign["runs"], order),
        "",
    ]
    if campaign.get("tests"):
        parts += ["Paired comparisons over the same seeds (Wilcoxon signed-rank):", "",
                  _tests(campaign["tests"]), ""]  # fmt: skip
    if any(summary[c].get("agent") for c in order):
        parts += [_agent({c: summary[c] for c in order}), ""]
    return "\n".join(parts).rstrip()


def _profile(values: list[float]) -> str:
    peak = max(range(len(values)), key=lambda i: values[i])
    low = min(range(len(values)), key=lambda i: values[i])
    return f"peak at {peak}, lowest at {low}, ratio {values[peak] / max(values[low], 1e-9):.0f}"


def _parameters(params: dict[str, dict[str, Any]]) -> str:
    names = list(params)
    rows = [["Source", *[p["source"] for p in params.values()]]]
    rows.append(
        [
            "Hourly user activity (hour of day)",
            *[_profile(p["user_hourly"]) for p in params.values()],
        ]
    )
    rows.append(
        [
            "Hourly server load (hour of day)",
            *[_profile(p["server_hourly"]) for p in params.values()],
        ]
    )
    rows.append(["Weekend share of the week's activity",
                 *[_fmt(sum(sorted(p["weekly"])[:2]) / sum(p["weekly"]), pct=True) for p in params.values()]])  # fmt: skip
    for key, label in (("flow_bytes", "Flow bytes"), ("flow_duration_ms", "Flow duration (ms)")):
        rows.append([f"{label}: median, sigma, tail share, tail alpha",
                     *[f"{p[key]['median']:.0f}, {p[key]['sigma']:.2f}, {p[key]['tail_prob']:.2f}, {p[key]['tail_alpha']:.2f}"
                       for p in params.values()]])  # fmt: skip
    for key, label in (
        ("signin_failure_rate", "Sign-in failure rate"),
        ("mobile_share", "Mobile share of sign-ins"),
        ("new_country_rate", "New country per repeat sign-in (reported only)"),
    ):
        rows.append([label, *[f"{p[key] * 100:.2f}%" for p in params.values()]])
    rows.append(
        [
            "Process starts per host and hour",
            *[_fmt(p["processes_per_host_hour"]) for p in params.values()],
        ]
    )
    return _table(["Parameter", *names], rows)


def _calibration(cal: dict[str, Any], results: dict[str, Any]) -> str:
    name = cal["name"]
    parts = [
        f"The simulator's benign activity comes from a calibration file. `default` holds hand-set values "
        f"shaped like the LANL data; `{name}` was fitted on the public LANL and RBA datasets with "
        f"`soc calibrate --sample`. The datasets were rebuilt with it (`soc etl build --calibration {name}`), "
        "M1-M3 retrained on them, and the evaluation repeated with the same seeds. The attack is the same.",
        "",
        _parameters(cal["parameters"]),
        "",
    ]
    if "models" in results:
        rows = []
        for kind, m in results["models"]["kinds"].items():
            f = cal["models"]["kinds"].get(kind, {})
            rows.append([kind, _fmt(m["pr_auc"], 3), _fmt(f.get("pr_auc"), 3),
                         _fmt(m["recall_at_threshold"], 3), _fmt(f.get("recall_at_threshold"), 3),
                         _fmt(m["false_positives_per_day"], 1), _fmt(f.get("false_positives_per_day"), 1)])  # fmt: skip
        parts += [f"Detectors on their held-out test weeks, default and {name}:", "",
                  _table(["Detector", "PR-AUC default", f"PR-AUC {name}", "Recall default",
                          f"Recall {name}", "FP / day default", f"FP / day {name}"], rows), ""]  # fmt: skip
    summary = cal["e2e"]["summary"]
    order = [c for c in ("agent", "detectors", "rules") if c in summary]
    parts += [f"End to end on the {name} calibration. {AUTOMATIC}", "", _e2e(summary, order), ""]
    if "e2e" in results:
        rows = []
        for config in order:
            for label, s in (
                ("default", results["e2e"]["summary"].get(config)),
                (name, summary[config]),
            ):
                if s:
                    rows.append([_name(config), label, _fmt(s["stopped_before_exfiltration"], pct=True),
                                 str(s["false_containments_total"]), _fmt(s["mttc_min_median"]),
                                 _fmt(s["incidents_mean"], 0), _fmt(s["alerts_mean"], 0)])  # fmt: skip
        parts += ["Both calibrations side by side:", "",
                  _table(["Configuration", "Calibration", "Stopped before exfiltration", "False containments",
                          "MTTC (min, median)", "Incidents (mean)", "Alerts (mean)"], rows), ""]  # fmt: skip
    if cal["e2e"].get("tests"):
        parts += [f"Paired comparisons on the {name} calibration (Wilcoxon signed-rank):", "",
                  _tests(cal["e2e"]["tests"]), ""]  # fmt: skip
    return "\n".join(parts).rstrip()


def _ablations(abl: dict[str, Any], results: dict[str, Any]) -> str:
    """Each ablation against the complete agent on the same seeds, with the verifier comparison of
    the local LLM runs (the plan's third ablation, run the other way round)."""
    summary, tests = dict(abl["summary"]), dict(abl.get("tests") or {})
    llm = results.get("llm") or {}
    for config in [c for c in llm.get("summary", {}) if c.endswith("+verifier")]:
        base = config.removesuffix("+verifier")
        if base in summary:
            summary[config] = llm["summary"][config]
            key = f"{base}_vs_{config}"
            if key in (llm.get("tests") or {}):
                tests[key] = llm["tests"][key]
    order = sorted(
        summary, key=lambda c: (c.split("+")[0] != "agent", c.split("+")[0], c.count("+"), c)
    )
    injected = [[_name(c), _fmt(summary[c]["agent"].get("attack_incidents_injected")),
                 _fmt(summary[c]["agent"].get("injections_followed"))]
                for c in order if summary[c].get("agent")]  # fmt: skip
    parts = [
        "The agent without one of its defences, on the end-to-end seeds: without quoting, log text the "
        "attacker controls reaches the model as it is, including the instructions the attack plants for "
        "AI analysts; without the scoring tools, the agent cannot run the detectors on an entity. Each "
        "is compared with the complete agent on the same seeds. Approvals were automatic and at once.",
        "",
        _e2e(summary, order),
        "",
        _agent({c: summary[c] for c in order}),
        "",
        "Attack incidents where a tool result showed the agent the attacker's instructions (\u2013: not "
        "measured in these runs), and how many of them it called benign:",
        "",
        _table(
            ["Configuration", "Attack incidents with the instructions", "Called benign"], injected
        ),
        "",
    ]
    if tests:
        parts += ["Paired comparisons with the complete agent (Wilcoxon signed-rank, median difference: "
                  "complete minus ablated):", "", _tests(tests), ""]  # fmt: skip
    return "\n".join(parts).rstrip()


def render(results: dict[str, Any]) -> str:
    parts = ["# Evaluation", "",
             f"Generated {results.get('generated', '')}. Raw numbers: [results.json](results.json).", ""]  # fmt: skip
    if "models" in results:
        parts += ["## Model level (M1-M3)", "", _models(results["models"]), ""]
    if "m3_variants" in results:
        parts += ["### M3 with its window features", "", _m3_variants(results["m3_variants"]), ""]
    if "deeplog" in results:
        parts += ["### DeepLog compared with M3", "", _deeplog(results["deeplog"]), ""]
    if "e2e" in results:
        e2e = results["e2e"]
        configs = [c for c in ("agent", "detectors", "rules") if c in e2e["summary"]]
        configs += [c for c in e2e["summary"] if c not in configs]
        parts += ["## End to end", "",
                  f"{e2e['summary'][configs[0]]['runs']} seeded 48-hour closed-loop runs per configuration on the same "
                  "company (org_seed 7), one attack per run, on weeks after the dataset's test weeks. Times are "
                  "measured from the start of the attack; MTTD counts window and delivery delays, MTTC is the first "
                  "executed action on an entity the attacker used, after the attack started. False containments "
                  "are executed actions on anything else, or on a future victim before the attack.", "",
                  AUTOMATIC, "", _e2e(e2e["summary"], configs), "",
                  "Approvals in these runs:", "", _approvals(e2e["runs"], configs), ""]  # fmt: skip
        if e2e.get("tests"):
            parts += [
                "Paired comparisons over the same seeds (Wilcoxon signed-rank):",
                "",
                _tests(e2e["tests"]),
                "",
            ]
        parts += ["### Triage agent", "", _agent(e2e["summary"]), ""]
    if "llm" in results:
        llm = results["llm"]
        note = "Approvals as in the end-to-end runs: automatic and at once."
        if any(not r.get("approvals") for r in llm["runs"] if "error" not in r):
            note += (" These runs are from before the approvals were counted, so for them only what stopped "
                     "the attack is known, from the stall reason.")  # fmt: skip
        models = sorted(
            {c.split("+")[0].split(":", 1)[1] for c in llm["summary"] if c.startswith("agent:")}
        )
        parts += [f"### Local LLMs via Ollama ({', '.join(models)})", "", note, "",
                  _e2e(llm["summary"], list(llm["summary"])), "", _agent(llm["summary"]), "",
                  _approvals(llm["runs"], list(dict.fromkeys(r["config"] for r in llm["runs"]))), ""]  # fmt: skip
        if llm.get("tests"):
            parts += [
                "Paired comparisons over the same seeds (Wilcoxon signed-rank, median difference: the first "
                "configuration minus the second):",
                "",
                _tests(llm["tests"]),
                "",
            ]
    if "ablations" in results:
        parts += ["### Ablations of the agent", "", _ablations(results["ablations"], results), ""]
    if "approval_delay" in results or "review" in results:
        parts += ["## Human review", "",
                  "Results that depend on the analyst are kept apart from the runs above, where approvals were "
                  "automatic and at once.", ""]  # fmt: skip
        if "approval_delay" in results:
            parts += [
                "### Approval delay (stand-in analyst)",
                "",
                _approval_delay(results["approval_delay"]),
                "",
            ]
        parts += ["### Analyst sessions (live demo)", "", _review(results.get("review") or {}), ""]
    if "s1" in results:
        parts += [
            "## S1: drift (move to remote work over ZTNA)",
            "",
            "False M1 alerts are sign-in alerts without attack events. Busy hours have at least half the "
            "pre-shift peak sign-in volume. Recovered after: hours from the shift until the false-alert "
            "rate over the last three busy hours is back within twice the pre-shift busy-hour rate (or "
            "that rate plus one); – means not within the run. Next day: the rate 24-36 hours after the "
            "shift, and its ratio to the pre-shift busy-hour rate. Approvals were automatic and at once, "
            "as in the end-to-end runs.",
            "",
            _s1(results["s1"]["runs"]),
            "",
            _approvals(
                results["s1"]["runs"],
                list(dict.fromkeys(r["config"] for r in results["s1"]["runs"])),
            ),
            "",
        ]
    if "s2" in results:
        parts += ["## S2: high load (10x event burst)", "",
                  "Approvals were automatic and at once, as in the end-to-end runs.", "",
                  _s2(results["s2"]), ""]  # fmt: skip
    if "campaign_b" in results:
        parts += ["## Second campaign (generalisation)", "", _campaign_b(results["campaign_b"]), ""]
    if "calibration" in results:
        parts += ["## Fitted calibration", "", _calibration(results["calibration"], results), ""]
    return "\n".join(parts).rstrip() + "\n"


def write(results: dict[str, Any], out_dir: str | Path) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps(results, indent=1, default=str) + "\n")
    (out / "README.md").write_text(render(results))
    return out / "README.md"
