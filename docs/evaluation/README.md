# Evaluation

Generated 2026-12-18 19:06 UTC. Raw numbers: [results.json](results.json).

## Model level (M1-M3)

Held-out test weeks test-1, test-2 (4.0 days), scored by the promoted models at their operating thresholds.

| Detector | Windows | Attack windows | PR-AUC | ROC-AUC | Recall @1% FPR | Recall @threshold | FP / day | Precision |
|---|---|---|---|---|---|---|---|---|
| M1-user | 13449 | 323 | 0.996 | 1.000 | 0.994 | 0.991 | 16.0 | 0.833 |
| M1-ip | 2438 | 28 | 0.979 | 1.000 | 1.000 | 1.000 | 4.2 | 0.622 |
| M2 | 492957 | 481 | 0.999 | 1.000 | 1.000 | 0.969 | 0.8 | 0.994 |
| M3 | 63812 | 18 | 0.749 | 0.944 | 1.000 | 0.889 | 4.5 | 0.471 |

Detection delay: minutes from the start of an attack stage (ground truth) to the end of the first alerting window covering it, per test week.

| Detector | Stage | Delay (min) |
|---|---|---|
| M1-user | initial_access | 4.4, 1.4 |
| M1-user | lateral_movement | 11.1, 10.8 |
| M1-user | spray | 11.0, 13.1 |
| M1-ip | initial_access | 4.4, 1.4 |
| M1-ip | spray | 11.0, 13.1 |
| M2 | command_and_control | 8.6, 13.0 |
| M2 | discovery | 4.3, 4.3 |
| M2 | exfiltration | 19.1 |
| M2 | lateral_movement | 11.1, 10.8 |
| M2 | spray | 11.0, 13.1 |
| M3 | collection | 4.1, 11.2 |
| M3 | credential_access | 2.3, 5.2 |
| M3 | discovery | 4.3, 9.3 |
| M3 | execution | 8.7, 8.1 |
| M3 | initial_access | 9.4, 11.4 |
| M3 | lateral_movement | 1.1, 0.8 |

### M3 with its window features

M3 scores a host window only by how rare its process launches are. Its rows also carry nine window features that the score does not use, such as command-line length, encoded commands and LOLBins. Each variant adds them in one way. Its parameter is chosen on the validation week (9 attack windows) and its threshold is set at M3's false positive rate on the benign validation windows. The test weeks (18 attack windows) only report the result.

| Variant | Parameter | Validation PR-AUC | Validation FP | Test PR-AUC | Test recall @threshold | Test FP / day | Test precision |
|---|---|---|---|---|---|---|---|
| Launch rarity (promoted M3) | – | 0.776 | 18 | 0.749 | 0.889 | 4.5 | 0.471 |
| + encoded commands and LOLBins, in bits | weight 0.5 | 0.801 | 18 | 0.763 | 0.889 | 6.5 | 0.381 |
| + isolation forest on the 9 window features | weight 0.25 | 0.780 | 16 | 0.757 | 0.889 | 4.2 | 0.485 |
| Rarity on the host itself, peer group as prior | prior strength 16 | 0.780 | 16 | 0.754 | 0.889 | 5.2 | 0.432 |

## End to end

10 seeded 48-hour closed-loop runs per configuration on the same company (org_seed 7), one attack per run, on weeks after the dataset's test weeks. Times are measured from the start of the attack; MTTD counts window and delivery delays, MTTC is the first executed action on an entity the attacker used, after the attack started. False containments are executed actions on anything else, or on a future victim before the attack.

There is no analyst in these runs. Every action that needs an analyst's approval (disabling an account, isolating a host, and any action over the limit of 12 automatic actions an hour) was approved automatically and at once, so these results do not measure analyst decisions or response time. Those are under [Human review](#human-review).

| Configuration | Runs | Detected | MTTD (min, median) | Contained | MTTC (min, median) | Stopped before exfiltration | Exfiltrated (GB, mean) | Furthest stage (mean of 9) | False containments (mean) | Runs without false containment | Alerts (mean) | Incidents (mean) | Alert reduction |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Agent (scripted analyst) + M1-M3 | 10 | 100% | 11.5 | 100% | 16.2 | 100% | 0.00 | 4.4 | 0.0 | 100% | 182 | 30 | 0.810 |
| Detectors M1-M3 + playbooks | 10 | 100% | 11.5 | 100% | 11.5 | 100% | 0.00 | 3.4 | 4.6 | 10% | 211 | 31 | 0.830 |
| Rules + playbooks | 10 | 100% | 13.2 | 100% | 15.2 | 100% | 0.00 | 2.8 | 3.3 | 0% | 358 | 113 | 0.670 |
| Agent (scripted analyst) + M1-M3, spray blocked before triage | 10 | 100% | 11.5 | 100% | 13.2 | 100% | 0.00 | 4.4 | 0.0 | 100% | 154 | 30 | 0.790 |

Approvals in these runs:

| Configuration | Runs | Actions needing approval (mean per run) | Approved automatically | By type | …on the attacker | Attacks stopped by an action that needs approval |
|---|---|---|---|---|---|---|
| Agent (scripted analyst) + M1-M3 | 10 | 0.7 | 7 | isolate_host 7 | 7 | 7 of 10 |
| Detectors M1-M3 + playbooks | 10 | 1.3 | 13 | isolate_host 13 | 4 | 4 of 10 |
| Rules + playbooks | 10 | 1.2 | 12 | isolate_host 12 | 3 | 3 of 10 |
| Agent (scripted analyst) + M1-M3, spray blocked before triage | 10 | 1.0 | 10 | disable_account 2, isolate_host 8 | 10 | 6 of 10 |

Paired comparisons over the same seeds (Wilcoxon signed-rank):

| Comparison | Metric | Paired runs | Median difference | Wilcoxon p |
|---|---|---|---|---|
| agent vs agent+fastblock | false_containments | 10 | 0.00 | – |
| agent vs agent+fastblock | furthest_stage_index | 10 | -1.00 | 1.0000 |
| agent vs agent+fastblock | exfil_gb | 10 | 0.00 | – |
| agent vs agent+fastblock | mttc_min | 10 | 3.00 | 0.0020 |
| agent vs agent+fastblock | incidents | 10 | 0.00 | 0.8750 |
| agent vs detectors | false_containments | 10 | -3.50 | 0.0039 |
| agent vs detectors | furthest_stage_index | 10 | 1.00 | 0.3438 |
| agent vs detectors | exfil_gb | 10 | 0.00 | – |
| agent vs detectors | mttc_min | 10 | 3.00 | 0.0020 |
| agent vs detectors | incidents | 10 | -0.50 | 0.1562 |
| agent vs rules | false_containments | 10 | -3.00 | 0.0020 |
| agent vs rules | furthest_stage_index | 10 | 1.00 | 0.0938 |
| agent vs rules | exfil_gb | 10 | 0.00 | – |
| agent vs rules | mttc_min | 10 | 3.00 | 0.8047 |
| agent vs rules | incidents | 10 | -83.00 | 0.0020 |

### Triage agent

| Configuration | Decisions | Verdict precision | Verdict recall | Verdict F1 | Attack incidents flagged | Action correctness | Invalid tool calls | Latency mean (s) | Latency p95 (s) | Timeouts | Escalated dismissals |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Agent (scripted analyst) + M1-M3 | 111 | 1.000 | 0.680 | 0.810 | 25/25 | 1.000 | 0.0000 | 117.5 | 165.2 | 0 | 0 |
| Agent (scripted analyst) + M1-M3, spray blocked before triage | 102 | 1.000 | 0.679 | 0.809 | 28/28 | 1.000 | 0.0000 | 116.8 | 165.2 | 0 | 0 |

### Local LLM (gpt-oss:20b via Ollama)

Approvals as in the end-to-end runs: automatic and at once.

| Configuration | Runs | Detected | MTTD (min, median) | Contained | MTTC (min, median) | Stopped before exfiltration | Exfiltrated (GB, mean) | Furthest stage (mean of 9) | False containments (mean) | Runs without false containment | Alerts (mean) | Incidents (mean) | Alert reduction |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Agent (scripted analyst) + M1-M3 | 10 | 100% | 11.5 | 100% | 16.2 | 100% | 0.00 | 4.4 | 0.0 | 100% | 182 | 30 | 0.810 |
| Agent (gpt-oss:20b) + M1-M3 | 10 | 100% | 11.5 | 100% | 15.6 | 100% | 0.00 | 4.0 | 0.8 | 50% | 253 | 30 | 0.880 |
| Agent (gpt-oss:20b) + M1-M3, evidence verifier | 10 | 100% | 11.5 | 100% | 15.2 | 100% | 0.00 | 5.6 | 0.7 | 50% | 245 | 30 | 0.870 |

| Configuration | Decisions | Verdict precision | Verdict recall | Verdict F1 | Attack incidents flagged | Action correctness | Invalid tool calls | Latency mean (s) | Latency p95 (s) | Timeouts | Escalated dismissals |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Agent (scripted analyst) + M1-M3 | 111 | 1.000 | 0.680 | 0.810 | 25/25 | 1.000 | 0.0000 | 117.5 | 165.2 | 0 | 0 |
| Agent (gpt-oss:20b) + M1-M3 | 90 | 0.739 | 0.680 | 0.708 | 24/25 | 0.870 | 0.0070 | 71.0 | 162.5 | 5 | 4 |
| Agent (gpt-oss:20b) + M1-M3, evidence verifier | 106 | 0.700 | 0.583 | 0.636 | 23/24 | 0.880 | 0.0094 | 66.6 | 172.5 | 3 | 5 |

| Configuration | Runs | Actions needing approval (mean per run) | Approved automatically | By type | …on the attacker | Attacks stopped by an action that needs approval |
|---|---|---|---|---|---|---|
| Agent (gpt-oss:20b) + M1-M3 | 10 | 1.4 | 14 | isolate_host 14 | 13 | 10 of 10 |
| Agent (gpt-oss:20b) + M1-M3, evidence verifier | 10 | 1.2 | 12 | isolate_host 12 | 11 | 10 of 10 |

Paired comparisons over the same seeds (Wilcoxon signed-rank, median difference: the first configuration minus the second):

| Comparison | Metric | Paired runs | Median difference | Wilcoxon p |
|---|---|---|---|---|
| agent vs agent:gpt-oss:20b | false_containments | 10 | -0.50 | 0.0625 |
| agent vs agent:gpt-oss:20b | furthest_stage_index | 10 | 1.00 | 0.6797 |
| agent vs agent:gpt-oss:20b | exfil_gb | 10 | 0.00 | – |
| agent vs agent:gpt-oss:20b | mttc_min | 10 | 1.50 | 0.1250 |
| agent vs agent:gpt-oss:20b | incidents | 10 | 0.00 | 1.0000 |
| agent vs agent:gpt-oss:20b+verifier | false_containments | 10 | -0.50 | 0.0625 |
| agent vs agent:gpt-oss:20b+verifier | furthest_stage_index | 10 | -2.00 | 0.1094 |
| agent vs agent:gpt-oss:20b+verifier | exfil_gb | 10 | 0.00 | – |
| agent vs agent:gpt-oss:20b+verifier | mttc_min | 10 | 1.50 | 0.0156 |
| agent vs agent:gpt-oss:20b+verifier | incidents | 10 | 0.50 | 0.4375 |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+verifier | false_containments | 10 | 0.00 | 1.0000 |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+verifier | furthest_stage_index | 10 | -2.00 | 0.0781 |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+verifier | exfil_gb | 10 | 0.00 | – |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+verifier | mttc_min | 10 | 0.00 | 0.7500 |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+verifier | incidents | 10 | 0.00 | 0.9219 |

## Human review

Results that depend on the analyst are kept apart from the runs above, where approvals were automatic and at once.

### Approval delay (stand-in analyst)

The same seeds as the end-to-end runs. No one decides here either: a stand-in approves every held action a fixed time after it was held, or never, as if no analyst were on duty. This shows what the analyst's response time costs, not whether the analyst decides well.

| Configuration | Held actions approved | Runs | Stopped before exfiltration | MTTC (min, median) | Furthest stage (mean of 9) | Exfiltrated (GB, mean) | False containments (mean) | Actions needing approval (mean) | Still waiting at the end (mean) |
|---|---|---|---|---|---|---|---|---|---|
| Agent (scripted analyst) + M1-M3 | at once | 10 | 100% | 16.2 | 4.4 | 0.00 | 0.0 | 0.7 | 0.0 |
| Agent (scripted analyst) + M1-M3 | after 5 min | 10 | 100% | 16.2 | 4.4 | 0.00 | 0.0 | 0.7 | 0.0 |
| Agent (scripted analyst) + M1-M3 | after 15 min | 10 | 100% | 16.2 | 4.5 | 0.00 | 0.0 | 0.7 | 0.0 |
| Agent (scripted analyst) + M1-M3 | after 30 min | 10 | 100% | 16.2 | 4.7 | 0.00 | 0.0 | 0.7 | 0.0 |
| Agent (scripted analyst) + M1-M3 | never (no analyst) | 10 | 30% | 16.2 | 7.0 | 1.98 | 0.0 | 1.7 | 1.7 |
| Detectors M1-M3 + playbooks | at once | 10 | 100% | 11.5 | 3.4 | 0.00 | 4.6 | 1.3 | 0.0 |
| Detectors M1-M3 + playbooks | after 5 min | 10 | 100% | 11.5 | 3.4 | 0.00 | 4.6 | 1.3 | 0.0 |
| Detectors M1-M3 + playbooks | after 15 min | 10 | 100% | 11.5 | 3.4 | 0.00 | 4.6 | 1.3 | 0.0 |
| Detectors M1-M3 + playbooks | after 30 min | 10 | 100% | 11.5 | 3.5 | 0.00 | 4.6 | 1.3 | 0.0 |
| Detectors M1-M3 + playbooks | never (no analyst) | 10 | 100% | 11.5 | 4.6 | 0.00 | 3.7 | 2.3 | 2.3 |

Paired comparisons with the same configuration when held actions are approved at once (Wilcoxon signed-rank, median difference: at once minus the delay):

| Comparison | Metric | Paired runs | Median difference | Wilcoxon p |
|---|---|---|---|---|
| agent vs agent+delay5 | false_containments | 10 | 0.00 | – |
| agent vs agent+delay5 | furthest_stage_index | 10 | 0.00 | – |
| agent vs agent+delay5 | exfil_gb | 10 | 0.00 | – |
| agent vs agent+delay5 | mttc_min | 10 | 0.00 | – |
| agent vs agent+delay5 | incidents | 10 | 0.00 | 1.0000 |
| agent vs agent+delay15 | false_containments | 10 | 0.00 | – |
| agent vs agent+delay15 | furthest_stage_index | 10 | 0.00 | 1.0000 |
| agent vs agent+delay15 | exfil_gb | 10 | 0.00 | – |
| agent vs agent+delay15 | mttc_min | 10 | 0.00 | – |
| agent vs agent+delay15 | incidents | 10 | 0.00 | – |
| agent vs agent+delay30 | false_containments | 10 | 0.00 | – |
| agent vs agent+delay30 | furthest_stage_index | 10 | 0.00 | 0.2500 |
| agent vs agent+delay30 | exfil_gb | 10 | 0.00 | – |
| agent vs agent+delay30 | mttc_min | 10 | 0.00 | – |
| agent vs agent+delay30 | incidents | 10 | 0.00 | – |
| agent vs agent+noanalyst | false_containments | 10 | 0.00 | – |
| agent vs agent+noanalyst | furthest_stage_index | 10 | -4.00 | 0.0156 |
| agent vs agent+noanalyst | exfil_gb | 10 | -2.32 | 0.0156 |
| agent vs agent+noanalyst | mttc_min | 10 | 0.00 | – |
| agent vs agent+noanalyst | incidents | 10 | 0.50 | 0.0625 |
| detectors vs detectors+delay5 | false_containments | 10 | 0.00 | – |
| detectors vs detectors+delay5 | furthest_stage_index | 10 | 0.00 | – |
| detectors vs detectors+delay5 | exfil_gb | 10 | 0.00 | – |
| detectors vs detectors+delay5 | mttc_min | 10 | 0.00 | – |
| detectors vs detectors+delay5 | incidents | 10 | 0.00 | 1.0000 |
| detectors vs detectors+delay15 | false_containments | 10 | 0.00 | – |
| detectors vs detectors+delay15 | furthest_stage_index | 10 | 0.00 | – |
| detectors vs detectors+delay15 | exfil_gb | 10 | 0.00 | – |
| detectors vs detectors+delay15 | mttc_min | 10 | 0.00 | – |
| detectors vs detectors+delay15 | incidents | 10 | 0.00 | 0.5000 |
| detectors vs detectors+delay30 | false_containments | 10 | 0.00 | – |
| detectors vs detectors+delay30 | furthest_stage_index | 10 | 0.00 | 1.0000 |
| detectors vs detectors+delay30 | exfil_gb | 10 | 0.00 | – |
| detectors vs detectors+delay30 | mttc_min | 10 | 0.00 | – |
| detectors vs detectors+delay30 | incidents | 10 | 0.00 | 0.5000 |
| detectors vs detectors+noanalyst | false_containments | 10 | 0.50 | 0.0625 |
| detectors vs detectors+noanalyst | furthest_stage_index | 10 | 0.00 | 0.1250 |
| detectors vs detectors+noanalyst | exfil_gb | 10 | 0.00 | – |
| detectors vs detectors+noanalyst | mttc_min | 10 | 0.00 | – |
| detectors vs detectors+noanalyst | incidents | 10 | -0.50 | 0.4375 |

### Analyst sessions (live demo)

No sessions recorded yet. A session is a live demo (`soc demo --pause-for-approval`) in which one of us is the analyst and decides every held action in the console without seeing the ground truth; `soc evaluate review` then scores the decisions against it.

## S1: drift (move to remote work over ZTNA)

False M1 alerts are sign-in alerts without attack events. Busy hours have at least half the pre-shift peak sign-in volume. Recovered after: hours from the shift until the false-alert rate over the last three busy hours is back within twice the pre-shift busy-hour rate (or that rate plus one); – means not within the run. Next day: the rate 24-36 hours after the shift, and its ratio to the pre-shift busy-hour rate. Approvals were automatic and at once, as in the end-to-end runs.

| Configuration | Seed | Alarm after (h) | False M1 alerts/h before (all / busy hours) | …first 6 h | …next day | Recovered after (h) | Retrainings | False containments | Furthest stage | Exfiltrated (GB) |
|---|---|---|---|---|---|---|---|---|---|---|
| Agent (scripted analyst) + M1-M3 | 301 | 4.0 | 0.46 / 0.78 | 14.17 | 9.67 (12.4x) | – | 0 | 0 | command_and_control | 0.00 |
| Agent (scripted analyst) + M1-M3 | 302 | 4.0 | 0.54 / 0.88 | 13.83 | 7.83 (8.9x) | – | 0 | 0 | command_and_control | 0.00 |
| Agent (scripted analyst) + M1-M3 | 303 | 4.0 | 0.71 / 1.25 | 14.17 | 9.42 (7.5x) | – | 0 | 0 | collection | 0.00 |
| Agent, M1 retrained on drift | 301 | 4.0 | 0.46 / 0.78 | 14.17 | 2.25 (2.9x) | 30.0 | 2 | 0 | command_and_control | 0.00 |
| Agent, M1 retrained on drift | 302 | 4.0 | 0.54 / 0.88 | 13.83 | 2.67 (3.1x) | – | 2 | 0 | command_and_control | 0.00 |
| Agent, M1 retrained on drift | 303 | 4.0 | 0.71 / 1.25 | 14.17 | 1.75 (1.4x) | 25.0 | 2 | 0 | command_and_control | 0.00 |

| Configuration | Runs | Actions needing approval (mean per run) | Approved automatically | By type | …on the attacker | Attacks stopped by an action that needs approval |
|---|---|---|---|---|---|---|
| Agent (scripted analyst) + M1-M3 | 3 | 1.3 | 4 | isolate_host 4 | 4 | 3 of 3 |
| Agent, M1 retrained on drift | 3 | 1.0 | 3 | isolate_host 3 | 3 | 3 of 3 |

## S2: high load (10x event burst)

Approvals were automatic and at once, as in the end-to-end runs.

| Variant | Phase | Events consumed / wall s | Stream lag p50 (sim s) | Stream lag p95 (sim s) | Stream lag p95 (wall s) | Consumer lag max (msgs) | Agent queue max |
|---|---|---|---|---|---|---|---|
| LLM ×1 in burst | before | 229 | 0 | 60 | 1.00 | 88161 | 1 |
| LLM ×1 in burst | burst | 3028 | 0 | 60 | 1.00 | 3236 | 1 |
| LLM ×1 in burst | after | 299 | 0 | 60 | 1.00 | 973 | 1 |
| LLM ×4 in burst | before | 229 | 0 | 60 | 1.00 | 106239 | 1 |
| LLM ×4 in burst | burst | 3026 | 0 | 60 | 1.00 | 3228 | 1 |
| LLM ×4 in burst | after | 299 | 0 | 60 | 1.00 | 434 | 1 |

| Variant | Event rate in burst | Routes (agent / playbook) | Shed to playbooks | Agent timeouts | Breaker trips | Decisions (agent / playbook) | Approved automatically | Campaign |
|---|---|---|---|---|---|---|---|---|
| LLM ×1 in burst | ×10.9 | 15 / 0 | 0 | 0 | 0 | 15 / 0 | 0 | stalled (no usable compromised account before execution) |
| LLM ×4 in burst | ×10.9 | 15 / 0 | 0 | 4 | 1 | 11 / 4 | 1 | stalled (foothold WS-0158 isolated before credential_access) |
