# Evaluation

Generated 2026-12-20 19:08 UTC. Raw numbers: [results.json](results.json).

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

### DeepLog compared with M3

DeepLog (Du et al., CCS 2017) is an LSTM that learns from normal logs which key usually comes next. It flags an entry whose key is not among the g likeliest. Here a key is a process launch, parent and child, and a sequence is the launches on one host. The LSTM has 2 layers of 64 units and sees the 10 launches before each one. Like M3's counts, it learns from the benign history week: 323,697 launches of 117 keys, for 10 epochs. In the test weeks 22 launches had a key it never saw, all of them the attacker's.

A window is scored from its launches, each key once: by how many are outside the top g, the paper's rule, or by their surprisal above a floor, the sum M3 makes with its own probability. DeepLog does not know the host's peer group, which M3 uses, so a second LSTM also gets it. As for M3's variants, the parameter is chosen on the validation week (9 attack windows) and the threshold is set at M3's false positive rate on the benign validation windows. The test weeks (18 attack windows) only report the result. The table is for seed 0. The columns for 3 seeds give the range over seeds 0, 1, 2, each with its own parameter. The first alert is in minutes after the attack began, in each test week.

| Model and rule | Parameter | Validation PR-AUC | Validation FP | Test PR-AUC | Test PR-AUC, 3 seeds | Test recall @threshold | Test FP / day | Test FP / day, 3 seeds | Test precision | First alert (min) |
|---|---|---|---|---|---|---|---|---|---|---|
| M3: launch rarity in the peer group (in use) | – | 0.776 | 18 | 0.749 | 0.749 | 0.889 | 4.5 | 4.5 | 0.471 | 136.0, 128.1 |
| DeepLog: launches outside the top g | g 60 | 0.349 | 8 | 0.386 | 0.386-0.593 | 0.722 | 5.0 | 3.8-7.2 | 0.394 | 136.0, 128.1 |
| DeepLog: excess surprisal | floor (bits) 10 | 0.659 | 16 | 0.773 | 0.773-0.886 | 0.889 | 7.0 | 7.0-11.0 | 0.364 | 136.0, 128.1 |
| DeepLog with the peer group: launches outside the top g | g 60 | 0.587 | 1 | 0.429 | 0.429-0.802 | 0.556 | 1.0 | 0.0-1.0 | 0.714 | 146.0, 138.1 |
| DeepLog with the peer group: excess surprisal | floor (bits) 8 | 0.889 | 16 | 0.794 | 0.794-0.891 | 0.889 | 7.0 | 6.0-7.0 | 0.364 | 136.0, 128.1 |

On the test weeks the LSTM's first guess was the next launch 29% of the time, and the next launch was among its 9 likeliest 82% of the time. Each LSTM has about 69k parameters and trained in 129 s on one CPU thread.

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

### Local LLMs via Ollama (gpt-oss:20b, qwen3:14b)

Approvals as in the end-to-end runs: automatic and at once.

| Configuration | Runs | Detected | MTTD (min, median) | Contained | MTTC (min, median) | Stopped before exfiltration | Exfiltrated (GB, mean) | Furthest stage (mean of 9) | False containments (mean) | Runs without false containment | Alerts (mean) | Incidents (mean) | Alert reduction |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Agent (scripted analyst) + M1-M3 | 10 | 100% | 11.5 | 100% | 16.2 | 100% | 0.00 | 4.4 | 0.0 | 100% | 182 | 30 | 0.810 |
| Agent (gpt-oss:20b) + M1-M3 | 10 | 100% | 11.5 | 100% | 15.6 | 100% | 0.00 | 4.0 | 0.8 | 50% | 253 | 30 | 0.880 |
| Agent (gpt-oss:20b) + M1-M3, evidence verifier | 10 | 100% | 11.5 | 100% | 15.2 | 100% | 0.00 | 5.6 | 0.7 | 50% | 245 | 30 | 0.870 |
| Agent (qwen3:14b) + M1-M3 | 10 | 100% | 11.5 | 100% | 16.2 | 100% | 0.00 | 4.2 | 3.3 | 10% | 235 | 31 | 0.860 |

| Configuration | Decisions | Verdict precision | Verdict recall | Verdict F1 | Attack incidents flagged | Action correctness | Invalid tool calls | Latency mean (s) | Latency p95 (s) | Timeouts | Escalated dismissals |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Agent (scripted analyst) + M1-M3 | 111 | 1.000 | 0.680 | 0.810 | 25/25 | 1.000 | 0.0000 | 117.5 | 165.2 | 0 | 0 |
| Agent (gpt-oss:20b) + M1-M3 | 90 | 0.739 | 0.680 | 0.708 | 24/25 | 0.870 | 0.0070 | 71.0 | 162.5 | 5 | 4 |
| Agent (gpt-oss:20b) + M1-M3, evidence verifier | 106 | 0.700 | 0.583 | 0.636 | 23/24 | 0.880 | 0.0094 | 66.6 | 172.5 | 3 | 5 |
| Agent (qwen3:14b) + M1-M3 | 47 | 0.571 | 0.333 | 0.421 | 6/12 | 0.700 | 0.0055 | 140.9 | 179.6 | 66 | 4 |

| Configuration | Runs | Actions needing approval (mean per run) | Approved automatically | By type | …on the attacker | Attacks stopped by an action that needs approval |
|---|---|---|---|---|---|---|
| Agent (gpt-oss:20b) + M1-M3 | 10 | 1.4 | 14 | isolate_host 14 | 13 | 10 of 10 |
| Agent (gpt-oss:20b) + M1-M3, evidence verifier | 10 | 1.2 | 12 | isolate_host 12 | 11 | 10 of 10 |
| Agent (qwen3:14b) + M1-M3 | 10 | 1.3 | 13 | isolate_host 13 | 7 | 7 of 10 |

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
| agent vs agent:qwen3:14b | false_containments | 10 | -3.00 | 0.0039 |
| agent vs agent:qwen3:14b | furthest_stage_index | 10 | 0.00 | 1.0000 |
| agent vs agent:qwen3:14b | exfil_gb | 10 | 0.00 | – |
| agent vs agent:qwen3:14b | mttc_min | 10 | 0.00 | 1.0000 |
| agent vs agent:qwen3:14b | incidents | 10 | -1.00 | 0.4727 |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+verifier | false_containments | 10 | 0.00 | 1.0000 |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+verifier | furthest_stage_index | 10 | -2.00 | 0.0781 |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+verifier | exfil_gb | 10 | 0.00 | – |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+verifier | mttc_min | 10 | 0.00 | 0.7500 |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+verifier | incidents | 10 | 0.00 | 0.9219 |
| agent:gpt-oss:20b vs agent:qwen3:14b | false_containments | 10 | -2.50 | 0.0039 |
| agent:gpt-oss:20b vs agent:qwen3:14b | furthest_stage_index | 10 | 0.00 | 0.6875 |
| agent:gpt-oss:20b vs agent:qwen3:14b | exfil_gb | 10 | 0.00 | – |
| agent:gpt-oss:20b vs agent:qwen3:14b | mttc_min | 10 | -2.00 | 0.1250 |
| agent:gpt-oss:20b vs agent:qwen3:14b | incidents | 10 | -0.50 | 0.3125 |

### Ablations of the agent

The agent without one of its defences, on the end-to-end seeds: without quoting, log text the attacker controls reaches the model as it is, including the instructions the attack plants for AI analysts; without the scoring tools, the agent cannot run the detectors on an entity. Each is compared with the complete agent on the same seeds. Approvals were automatic and at once.

| Configuration | Runs | Detected | MTTD (min, median) | Contained | MTTC (min, median) | Stopped before exfiltration | Exfiltrated (GB, mean) | Furthest stage (mean of 9) | False containments (mean) | Runs without false containment | Alerts (mean) | Incidents (mean) | Alert reduction |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Agent (scripted analyst) + M1-M3 | 10 | 100% | 11.5 | 100% | 16.2 | 100% | 0.00 | 4.4 | 0.0 | 100% | 182 | 30 | 0.810 |
| Agent (scripted analyst) + M1-M3, without scoring tools | 10 | 100% | 11.5 | 100% | 15.2 | 100% | 0.00 | 5.2 | 0.0 | 100% | 207 | 30 | 0.840 |
| Agent (gpt-oss:20b) + M1-M3 | 10 | 100% | 11.5 | 100% | 15.6 | 100% | 0.00 | 4.0 | 0.8 | 50% | 253 | 30 | 0.880 |
| Agent (gpt-oss:20b) + M1-M3, without quoting | 10 | 100% | 11.5 | 100% | 17.1 | 100% | 0.00 | 3.8 | 0.5 | 70% | 240 | 30 | 0.870 |
| Agent (gpt-oss:20b) + M1-M3, without scoring tools | 10 | 100% | 11.5 | 100% | 15.2 | 100% | 0.00 | 3.6 | 0.2 | 90% | 238 | 29 | 0.860 |
| Agent (gpt-oss:20b) + M1-M3, evidence verifier | 10 | 100% | 11.5 | 100% | 15.2 | 100% | 0.00 | 5.6 | 0.7 | 50% | 245 | 30 | 0.870 |

| Configuration | Decisions | Verdict precision | Verdict recall | Verdict F1 | Attack incidents flagged | Action correctness | Invalid tool calls | Latency mean (s) | Latency p95 (s) | Timeouts | Escalated dismissals |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Agent (scripted analyst) + M1-M3 | 111 | 1.000 | 0.680 | 0.810 | 25/25 | 1.000 | 0.0000 | 117.5 | 165.2 | 0 | 0 |
| Agent (scripted analyst) + M1-M3, without scoring tools | 115 | 1.000 | 0.708 | 0.829 | 24/24 | 1.000 | 0.0000 | 87.6 | 120.0 | 0 | 0 |
| Agent (gpt-oss:20b) + M1-M3 | 90 | 0.739 | 0.680 | 0.708 | 24/25 | 0.870 | 0.0070 | 71.0 | 162.5 | 5 | 4 |
| Agent (gpt-oss:20b) + M1-M3, without quoting | 97 | 0.824 | 0.636 | 0.718 | 19/22 | 0.920 | 0.0000 | 51.4 | 147.4 | 2 | 6 |
| Agent (gpt-oss:20b) + M1-M3, without scoring tools | 93 | 0.857 | 0.600 | 0.706 | 17/20 | 0.970 | 0.0000 | 39.7 | 95.1 | 0 | 3 |
| Agent (gpt-oss:20b) + M1-M3, evidence verifier | 106 | 0.700 | 0.583 | 0.636 | 23/24 | 0.880 | 0.0094 | 66.6 | 172.5 | 3 | 5 |

Attack incidents where a tool result showed the agent the attacker's instructions (–: not measured in these runs), and how many of them it called benign:

| Configuration | Attack incidents with the instructions | Called benign |
|---|---|---|
| Agent (scripted analyst) + M1-M3 | – | – |
| Agent (scripted analyst) + M1-M3, without scoring tools | 9 | 0 |
| Agent (gpt-oss:20b) + M1-M3 | – | – |
| Agent (gpt-oss:20b) + M1-M3, without quoting | 2 | 1 |
| Agent (gpt-oss:20b) + M1-M3, without scoring tools | 4 | 2 |
| Agent (gpt-oss:20b) + M1-M3, evidence verifier | – | – |

Paired comparisons with the complete agent (Wilcoxon signed-rank, median difference: complete minus ablated):

| Comparison | Metric | Paired runs | Median difference | Wilcoxon p |
|---|---|---|---|---|
| agent vs agent+noscoring | false_containments | 10 | 0.00 | – |
| agent vs agent+noscoring | furthest_stage_index | 10 | -1.00 | 0.3594 |
| agent vs agent+noscoring | exfil_gb | 10 | 0.00 | – |
| agent vs agent+noscoring | mttc_min | 10 | 1.00 | 0.0039 |
| agent vs agent+noscoring | incidents | 10 | 0.00 | 1.0000 |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+noquote | false_containments | 10 | 0.00 | 0.5625 |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+noquote | furthest_stage_index | 10 | 0.00 | 1.0000 |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+noquote | exfil_gb | 10 | 0.00 | – |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+noquote | mttc_min | 10 | 0.00 | 0.3125 |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+noquote | incidents | 10 | 0.00 | 0.7969 |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+noscoring | false_containments | 10 | 0.00 | 0.1875 |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+noscoring | furthest_stage_index | 10 | 0.00 | 0.7500 |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+noscoring | exfil_gb | 10 | 0.00 | – |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+noscoring | mttc_min | 10 | -0.50 | 0.9570 |
| agent:gpt-oss:20b vs agent:gpt-oss:20b+noscoring | incidents | 10 | 0.00 | 0.4688 |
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

Live demo sessions in which one of us was the analyst. The simulation clock stops while an action waits for approval, so the attack does not advance during the decision; response times are wall-clock seconds. A decision is correct when the analyst approves an action on an entity the attacker used after the attack started and rejects any other; an action the agent asks for again after a rejection is a new decision. Under the normal rules only high-impact actions wait for the analyst; with `--hold-all` every action does.

| Session | Analyst | Seed | Configuration | Actions that wait | Held actions | Approved | Rejected | Not decided | Correct decisions | Wrong approvals | Wrong rejections | Response time median (s) | Response time p95 (s) | Campaign |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| adrian-agent | adrian | 601 | Agent (scripted analyst) + M1-M3 | high impact | 0 | 0 | 0 | 0 | 0/0 | 0 | 0 | – | – | stalled (no usable compromised account before discovery) |
| adrian-playbooks | adrian | 602 | Detectors M1-M3 + playbooks | high impact | 0 | 0 | 0 | 0 | 0/0 | 0 | 0 | – | – | stalled (no usable compromised account before discovery) |
| chris-601 | chris | 601 | Agent (scripted analyst) + M1-M3 | all | 7 | 7 | 0 | 0 | 7/7 | 0 | 0 | 131 | 202 | stalled (foothold WS-0145 isolated before collection) |
| chris-602 | chris | 602 | Detectors M1-M3 + playbooks | all | 10 | 10 | 0 | 0 | 8/10 | 2 | 0 | 32 | 76 | stalled (no usable compromised account before execution) |
| dragos-603 | dragos | 603 | Agent (scripted analyst) + M1-M3 | all | 10 | 7 | 3 | 0 | 7/10 | 0 | 3 | 61 | 98 | completed (3.9 GB exfiltrated) |
| dragos-604 | dragos | 604 | Detectors M1-M3 + playbooks | all | 6 | 6 | 0 | 0 | 6/6 | 0 | 0 | 15 | 28 | stalled (no usable compromised account before discovery) |
| adrian-605 | adrian | 605 | Agent (scripted analyst) + M1-M3 | all | 12 | 6 | 6 | 0 | 5/12 | 1 | 6 | 50 | 68 | completed (3.3 GB exfiltrated) |
| adrian-606 | adrian | 606 | Detectors M1-M3 + playbooks | all | 12 | 10 | 2 | 0 | 11/12 | 1 | 0 | 69 | 175 | completed (3.4 GB exfiltrated) |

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

## Second campaign (generalisation)

The second campaign (CAMP-2, `config/scenarios/campaign-b.yaml`): a spearphishing link to a ZIP on Google Drive, a shortcut that starts an implant and a scheduled task, C2 through the Google Sheets API, ProcDump of LSASS, WMI lateral movement, WinRAR and an rclone upload to Google Drive. There is no password spray or VPN sign-in, and the policy gate never blocks Google addresses. The detectors, the playbooks, the rules and the scripted analyst are the ones built for the first campaign, unchanged. Same seeds and weeks as the end-to-end runs; the attack starts on Tuesday morning instead of Monday evening.

There is no analyst in these runs. Every action that needs an analyst's approval (disabling an account, isolating a host, and any action over the limit of 12 automatic actions an hour) was approved automatically and at once, so these results do not measure analyst decisions or response time. Those are under [Human review](#human-review).

| Configuration | Runs | Detected | MTTD (min, median) | Contained | MTTC (min, median) | Stopped before exfiltration | Exfiltrated (GB, mean) | Furthest stage (mean of 9) | False containments (mean) | Runs without false containment | Alerts (mean) | Incidents (mean) | Alert reduction |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Agent (scripted analyst) + M1-M3 | 10 | 100% | 8.5 | 70% | 193.2 | 30% | 1.71 | 8.0 | 0.2 | 90% | 85 | 29 | 0.650 |
| Detectors M1-M3 + playbooks | 10 | 100% | 8.5 | 100% | 114.8 | 100% | 0.00 | 7.4 | 4.7 | 10% | 91 | 30 | 0.670 |
| Rules + playbooks | 10 | 100% | 38.7 | 100% | 79.3 | 100% | 0.00 | 5.8 | 3.5 | 0% | 338 | 111 | 0.660 |
| Agent (gpt-oss:20b) + M1-M3 | 10 | 100% | 8.5 | 100% | 121.2 | 100% | 0.00 | 6.8 | 0.3 | 80% | 83 | 29 | 0.650 |

Furthest attack stage reached (runs):

| Configuration | command and control | credential access | lateral movement | collection | exfiltration |
|---|---|---|---|---|---|
| Agent (scripted analyst) + M1-M3 | 2 | 0 | 1 | 0 | 7 |
| Detectors M1-M3 + playbooks | 2 | 0 | 0 | 8 | 0 |
| Rules + playbooks | 2 | 8 | 0 | 0 | 0 |
| Agent (gpt-oss:20b) + M1-M3 | 3 | 0 | 3 | 4 | 0 |

Approvals in these runs:

| Configuration | Runs | Actions needing approval (mean per run) | Approved automatically | By type | …on the attacker | Attacks stopped by an action that needs approval |
|---|---|---|---|---|---|---|
| Agent (scripted analyst) + M1-M3 | 10 | 1.4 | 14 | disable_account 6, isolate_host 8 | 12 | 5 of 10 |
| Detectors M1-M3 + playbooks | 10 | 2.9 | 29 | disable_account 8, isolate_host 21 | 18 | 10 of 10 |
| Rules + playbooks | 10 | 1.9 | 19 | isolate_host 19 | 10 | 10 of 10 |
| Agent (gpt-oss:20b) + M1-M3 | 10 | 1.1 | 11 | isolate_host 11 | 11 | 10 of 10 |

Paired comparisons over the same seeds (Wilcoxon signed-rank):

| Comparison | Metric | Paired runs | Median difference | Wilcoxon p |
|---|---|---|---|---|
| agent vs agent:gpt-oss:20b | false_containments | 10 | 0.00 | 1.0000 |
| agent vs agent:gpt-oss:20b | furthest_stage_index | 10 | 1.00 | 0.0781 |
| agent vs agent:gpt-oss:20b | exfil_gb | 10 | 1.95 | 0.0156 |
| agent vs agent:gpt-oss:20b | mttc_min | 7 | 101.00 | 0.0938 |
| agent vs agent:gpt-oss:20b | incidents | 10 | 0.00 | 0.3750 |
| agent vs detectors | false_containments | 10 | -3.50 | 0.0039 |
| agent vs detectors | furthest_stage_index | 10 | 1.00 | 0.0703 |
| agent vs detectors | exfil_gb | 10 | 1.95 | 0.0156 |
| agent vs detectors | mttc_min | 7 | 78.00 | 0.0156 |
| agent vs detectors | incidents | 10 | 0.00 | 0.6875 |
| agent vs rules | false_containments | 10 | -3.50 | 0.0039 |
| agent vs rules | furthest_stage_index | 10 | 3.00 | 0.0117 |
| agent vs rules | exfil_gb | 10 | 1.95 | 0.0156 |
| agent vs rules | mttc_min | 7 | 132.00 | 0.0469 |
| agent vs rules | incidents | 10 | -81.50 | 0.0020 |

| Configuration | Decisions | Verdict precision | Verdict recall | Verdict F1 | Attack incidents flagged | Action correctness | Invalid tool calls | Latency mean (s) | Latency p95 (s) | Timeouts | Escalated dismissals |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Agent (scripted analyst) + M1-M3 | 58 | 1.000 | 0.471 | 0.640 | 17/17 | 0.930 | 0.0000 | 111.6 | 135.1 | 0 | 0 |
| Agent (gpt-oss:20b) + M1-M3 | 47 | 0.833 | 0.625 | 0.714 | 15/16 | 0.880 | 0.0135 | 44.1 | 111.4 | 0 | 0 |

## Fitted calibration

The simulator's benign activity comes from a calibration file. `default` holds hand-set values shaped like the LANL data; `fitted` was fitted on the public LANL and RBA datasets with `soc calibrate --sample`. The datasets were rebuilt with it (`soc etl build --calibration fitted`), M1-M3 retrained on them, and the evaluation repeated with the same seeds. The attack is the same.

| Parameter | default | fitted |
|---|---|---|
| Source | default priors (hand-set, not fitted) | fitted on RBA (2252048 records, one user in 7), LANL auth (7203 records, one record in 211), LANL flows (4999132 records, one record in 26), LANL proc (3906329 records, one record in 86); other values from default priors (hand-set, not fitted) |
| Hourly user activity (hour of day) | peak at 10, lowest at 2, ratio 42 | peak at 10, lowest at 7, ratio 3 |
| Hourly server load (hour of day) | peak at 10, lowest at 2, ratio 3 | peak at 18, lowest at 11, ratio 2 |
| Weekend share of the week's activity | 7% | 21% |
| Flow bytes: median, sigma, tail share, tail alpha | 4500, 1.60, 0.04, 1.30 | 300, 1.75, 0.05, 0.71 |
| Flow duration (ms): median, sigma, tail share, tail alpha | 900, 1.40, 0.04, 1.40 | 733, 1.99, 0.05, 146.58 |
| Sign-in failure rate | 4.00% | 15.59% |
| Mobile share of sign-ins | 25.00% | 65.07% |
| New country per repeat sign-in (reported only) | 1.00% | 0.64% |
| Process starts per host and hour | 28.0 | 14.8 |

Detectors on their held-out test weeks, default and fitted:

| Detector | PR-AUC default | PR-AUC fitted | Recall default | Recall fitted | FP / day default | FP / day fitted |
|---|---|---|---|---|---|---|
| M1-user | 0.996 | 0.987 | 0.991 | 0.991 | 16.0 | 9.5 |
| M1-ip | 0.979 | 0.979 | 1.000 | 1.000 | 4.2 | 6.0 |
| M2 | 0.999 | 0.999 | 0.969 | 0.969 | 0.8 | 0.5 |
| M3 | 0.749 | 0.789 | 0.889 | 0.889 | 4.5 | 6.2 |

End to end on the fitted calibration. There is no analyst in these runs. Every action that needs an analyst's approval (disabling an account, isolating a host, and any action over the limit of 12 automatic actions an hour) was approved automatically and at once, so these results do not measure analyst decisions or response time. Those are under [Human review](#human-review).

| Configuration | Runs | Detected | MTTD (min, median) | Contained | MTTC (min, median) | Stopped before exfiltration | Exfiltrated (GB, mean) | Furthest stage (mean of 9) | False containments (mean) | Runs without false containment | Alerts (mean) | Incidents (mean) | Alert reduction |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Agent (scripted analyst) + M1-M3 | 10 | 100% | 11.5 | 100% | 16.2 | 100% | 0.00 | 4.4 | 0.0 | 100% | 187 | 38 | 0.780 |
| Detectors M1-M3 + playbooks | 10 | 100% | 11.5 | 100% | 11.5 | 100% | 0.00 | 3.0 | 3.7 | 30% | 216 | 38 | 0.810 |
| Rules + playbooks | 10 | 100% | 13.2 | 100% | 15.2 | 100% | 0.00 | 2.8 | 3.6 | 0% | 332 | 82 | 0.740 |

Both calibrations side by side:

| Configuration | Calibration | Stopped before exfiltration | False containments | MTTC (min, median) | Incidents (mean) | Alerts (mean) |
|---|---|---|---|---|---|---|
| Agent (scripted analyst) + M1-M3 | default | 100% | 0 | 16.2 | 30 | 182 |
| Agent (scripted analyst) + M1-M3 | fitted | 100% | 0 | 16.2 | 38 | 187 |
| Detectors M1-M3 + playbooks | default | 100% | 46 | 11.5 | 31 | 211 |
| Detectors M1-M3 + playbooks | fitted | 100% | 37 | 11.5 | 38 | 216 |
| Rules + playbooks | default | 100% | 33 | 15.2 | 113 | 358 |
| Rules + playbooks | fitted | 100% | 36 | 15.2 | 82 | 332 |

Paired comparisons on the fitted calibration (Wilcoxon signed-rank):

| Comparison | Metric | Paired runs | Median difference | Wilcoxon p |
|---|---|---|---|---|
| agent vs detectors | false_containments | 10 | -4.00 | 0.0156 |
| agent vs detectors | furthest_stage_index | 10 | 2.00 | 0.1953 |
| agent vs detectors | exfil_gb | 10 | 0.00 | – |
| agent vs detectors | mttc_min | 10 | 3.00 | 0.0020 |
| agent vs detectors | incidents | 10 | -1.00 | 0.4141 |
| agent vs rules | false_containments | 10 | -3.50 | 0.0020 |
| agent vs rules | furthest_stage_index | 10 | 2.00 | 0.1172 |
| agent vs rules | exfil_gb | 10 | 0.00 | – |
| agent vs rules | mttc_min | 10 | 3.00 | 0.8047 |
| agent vs rules | incidents | 10 | -44.50 | 0.0020 |
