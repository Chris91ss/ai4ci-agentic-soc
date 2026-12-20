<p align="center">
  <a href="https://chris91ss.github.io/ai4ci-agentic-soc/"><img src="web/public/social.png" width="857" alt="Agentic SOC: a local-LLM analyst that investigates, contains and shows its evidence, beside an incident the agent contained: risk 0.95, alerts from three detectors, and the attacker's techniques"></a>
</p>

<p align="center">
  <a href="https://github.com/Chris91ss/ai4ci-agentic-soc/actions/workflows/ci.yml"><img src="https://github.com/Chris91ss/ai4ci-agentic-soc/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://chris91ss.github.io/ai4ci-agentic-soc/"><img src="https://github.com/Chris91ss/ai4ci-agentic-soc/actions/workflows/pages.yml/badge.svg?branch=main" alt="Live demo"></a>
  <img src="https://img.shields.io/badge/python-3.12-blue.svg" alt="Python 3.12">
  <img src="https://img.shields.io/badge/Next.js-16-black.svg" alt="Next.js 16">
  <img src="https://img.shields.io/badge/LLM-gpt--oss%3A20b%20on%20Ollama-6e56cf.svg" alt="gpt-oss:20b on Ollama">
  <img src="https://img.shields.io/badge/agent%20tools-MCP-0a7ea4.svg" alt="Agent tools over MCP">
</p>

Agentic SOC is a Security Operations Center for a simulated company of 200 people and 250 hosts. A seeded simulator emits three asynchronous streams, sign-ins, network flows and endpoint processes, and hides a multi-stage intrusion among benign look-alikes. Three detectors score the streams online, a correlation engine links their alerts into incidents, and a triage agent running locally on gpt-oss:20b investigates the risky ones through seven MCP tools, decides a verdict and contains the attack. Its actions go back into the simulator, where blocked addresses, revoked sessions and isolated hosts stall the attacker. Over ten seeded 48-hour runs, with the actions that wait for an analyst approved automatically, the agent on gpt-oss:20b stopped every intrusion before exfiltration and made 8 false containments, where playbooks on the same detectors made 46. A scripted analyst with the same tools, which stands in for the model in most other experiments, made none. An AI4CI course project: the proposal is the [RFC](docs/rfc/0001-agentic-soc.md), and the architecture and the plan to the final presentation are in [docs/architecture](docs/architecture/README.md).

<p align="center">
  <a href="https://chris91ss.github.io/ai4ci-agentic-soc/"><img src="docs/assets/demo.gif" width="857" alt="The live demo: the overview of a recorded run replaying, the incident queue, an incident the agent contained with its alert lanes, the agent's investigation over MCP tool by tool, the evidence behind the verdict, and the evaluation of the agent against the baselines"></a>
</p>
<p align="center"><em>The <a href="https://chris91ss.github.io/ai4ci-agentic-soc/">live demo</a> on GitHub Pages: a recorded run, an incident the agent contained, its investigation, its evidence, and the evaluation.</em></p>

| 10/10 | 8 vs 46 | −81% | 4 h | 10.9× |
| :---: | :---: | :---: | :---: | :---: |
| intrusions stopped before exfiltration by the agent on gpt-oss:20b, over ten seeded runs with held actions approved automatically | false containments: gpt-oss:20b against playbooks on the same detectors (0 for the scripted analyst) | alerts folded into incidents by correlation (182 → 30 a run) | from the move to remote work to the drift alarm (scenario S1) | event burst absorbed with the stream lag held at one minute (S2) |

## What's inside

| Part | What it does | How it is checked |
| --- | --- | --- |
| **[Simulated enterprise](#the-simulated-enterprise)** | 200 users and 250 hosts with roles, offices, schedules and network zones; three streams with their own rates, delivery delays, duplicates and malformed events; two ATT&CK campaigns among benign look-alikes; containment applied back to the simulation | Unit tests of volumes, seasonality, determinism under a seed, and of how each containment changes what the simulator emits |
| **[Streaming and storage](#how-an-incident-is-handled)** | Redpanda topics, schema validation with a dead-letter topic, de-duplication, normalisation and enrichment; TimescaleDB as the hot store, a Parquet lake and DuckDB for the offline ETL | Unit tests, and integration tests against Redpanda and TimescaleDB |
| **[Detectors](#detectors)** | M1, Isolation Forests on sign-ins per account and per source address; M2, LightGBM on flows with beacon-periodicity features; M3, rarity of parent-child process pairs; event-time windows with watermarks; served over REST | Scored on held-out test weeks: PR-AUC, recall at 1% FPR, false positives per day, detection delay |
| **[Correlation and routing](#how-an-incident-is-handled)** | Alerts linked by user, host and address into risk-scored incidents; low-risk ones are logged, the rest go to the agent by priority, and to deterministic playbooks when it times out or its queue saturates; optionally a clear password spray is blocked before the agent's triage | Unit tests, and the S2 load run |
| **[Triage agent](#the-triage-agent)** | gpt-oss:20b on Ollama in a ReAct loop over seven MCP tools, returning a JSON-schema decision; log fields reach it only as quoted data, dismissals must cite evidence, actions pass a policy gate, and an optional verifier vetoes actions its evidence does not justify | Tests with a planted prompt injection and malformed tool calls; gpt-oss:20b and Qwen3-14B on ten seeds, gpt-oss:20b on the second campaign |
| **[Evidence and feedback](#the-console)** | Every verdict stored with the events, detector scores, entity baselines and tool calls it cites, filterable by entity, stream, detector and time; analyst feedback feeds per-detector false-positive statistics | Tests that every cited item exists and that feedback reaches the statistics |
| **[Console](#the-console)** | Next.js 16 with Tabler icons, framer-motion and Recharts: overview, incident queue, timelines, agent trace, evidence, approvals, metrics with the drift monitor, the evaluation and the audit log; live over server-sent events, or a recorded run replayed as a static site | Lint, tests and build in CI. Headless Chrome captures the replay and a separate live run for the approval inbox |
| **[Evaluation](#results)** | `soc evaluate`: the detectors on held-out weeks with an M3 ablation and a DeepLog-style LSTM, ten seeds of the agent against rules and against detectors with playbooks, paired Wilcoxon tests, human review (approval delays and analyst sessions), S1 drift, S2 load, two local LLMs, ablations of the agent, a second campaign and a fitted calibration | The raw numbers and the report in [docs/evaluation](docs/evaluation/README.md) |

**Contents:** [Try it](#try-it) · [The console](#the-console) · [How an incident is handled](#how-an-incident-is-handled) · [The simulated enterprise](#the-simulated-enterprise) · [Detectors](#detectors) · [The triage agent](#the-triage-agent) · [Results](#results) · [Running it](#running-it) · [Layout](#repository-layout) · [Tests and CI](#tests-and-ci) · [Credits](#authors-and-credits)

## Try it

**[Open the live demo](https://chris91ss.github.io/ai4ci-agentic-soc/).** It replays a recorded 72-hour run of scenario S1: on the second day most of the company moves to remote work, the drift monitor alarms and M1 is retrained, and on the third day the intrusion begins. The replay plays the pipeline's log at 15 simulated minutes a second (pause, restart or speed it up in the top bar); every incident, the agent's investigation, the evidence, the metrics and the evaluation can be opened. Approvals and feedback are read-only in the demo. Press <kbd>⌘</kbd> <kbd>K</kbd> to search incidents and entities.

Or run the whole loop yourself, with the console attached to the live pipeline:

```bash
brew install libomp                    # macOS: LightGBM needs OpenMP
uv sync
uv run soc etl build                   # simulate the datasets into data/, about 7 minutes
uv run soc train                       # train M1-M3 into models/
uv run soc demo --speed 120            # simulator, pipeline, console API; attack after 2 min
cd web && npm install && npm run dev   # the console, on http://localhost:3000
```

The demo uses the scripted analyst. With [Ollama](https://ollama.com) and `ollama pull gpt-oss:20b`, `--llm ollama:gpt-oss:20b` puts the local model in its place, in `soc demo` as in `soc run`. The local model needs about a minute per incident, which is two simulated hours at 120×, so in the demo also add `--pause-for-agent`: the simulation clock then stops while the agent investigates.

To play the analyst, run `uv run soc demo --speed 120 --hold-all --pause-for-approval`. Every action the policy allows waits for you, not just the high-impact ones. The clock stops until you have reviewed them all. Use the speed control beside the clock to get through quiet hours. After the demo, [score your decisions](web/README.md#run) with `soc evaluate review`.

## The console

<p align="center">
  <img src="docs/assets/overview.png" width="857" alt="The overview of the recorded run: 545 thousand events, 251 alerts, 77 incidents and 5 containments, the stream health chart of sign-ins, flows and processes, the incident status donut, the highest-priority incidents, and the activity replay">
</p>

- **The overview** counts the run's events, alerts, incidents, containments and the agent's latency, charts the three streams as they were ingested, and replays the pipeline's activity: alerts, incidents, routing, decisions and actions, as they happened. The card at the foot of the sidebar says what is on screen, the live pipeline or a recorded run, how far its replay has got, and which agent decided.
- **The incident queue** ranks incidents by priority and risk. Read the first signal or expand the row to see the rest. Search for a technique by name or code, for example `Password Spraying` or `T1110.003`.

<p align="center">
  <img src="docs/assets/incident.png" width="857" alt="An incident the agent contained: INC-00055, priority 1, malicious with 96% confidence, risk 0.95; rare process launches and a network sweep from the foothold workstation, the ATT&CK techniques coloured by tactic, the users and hosts involved, and the alert lanes of M1, M2 and M3 over three hours with the agent's responses">
</p>

- **[An incident](https://chris91ss.github.io/ai4ci-agentic-soc/incident/?id=INC-00055)** lists the signals behind its risk score. Select an ATT&CK code to see its name. Red diamonds mark later-stage tactics, not a malicious verdict. Select an alert in a detector's lane to see which features drove its score.

<p align="center">
  <img src="docs/assets/trace.png" width="857" alt="The agent's trace for that incident: a malicious verdict that notes a prompt injection in the log data, the actions it took, isolating the workstation and blocking the attacker's address, the alerts it cited, and its nine ReAct steps over MCP, from get_incident to score_flows and get_entity_timeline">
</p>

- **[The agent trace](https://chris91ss.github.io/ai4ci-agentic-soc/incident/?id=INC-00055&tab=trace)** shows the decision, its rationale and the MCP calls. Here the agent flagged an instruction planted in a command line instead of obeying it. It reached the same decision at 11:05 and 11:23. Expand the earlier review to compare its citations, techniques and tool calls.
- **Evidence.** Select a citation to open the exact item, already expanded, at a link you can share. **Show all evidence** returns to the events, detector scores, baselines and tool calls for the incident.
- **[An entity's timeline](https://chris91ss.github.io/ai4ci-agentic-soc/entity/?e=host%3AWS-0156)** groups consecutive similar events. On WS-0156, 38 flows to the endpoint monitoring server fit in one row. Expand it to inspect individual flows, or turn off **Group repeats**. The chart counts loaded events, not groups or all traffic in the company. Select a bar to narrow the list.
- **Response** lists proposed actions and lets the analyst label the incident. Those labels feed the per-detector false-positive statistics on **Metrics**. Open any action to see who requested it, what evidence they cited and what the policy gate and executor did. You can verify the hash chain on the **Audit log** page.

<p align="center">
  <img src="docs/assets/approval.png" width="857" alt="The live approval inbox with four requests, oldest first. The open request shows the evidence for revoking sessions, what approval or rejection would do, and the three decision controls.">
</p>

**Reviewing a live request.** A notification previews the evidence and the consequences of approving or rejecting. Open **Approvals** beside the clock to see the oldest requests first. **Approve &amp; next** approves only the current request. Once it executes, the console refreshes the queue and opens the next request for you to review. **Reject** asks for confirmation and an optional reason. It declines only this request. The screenshot is from a separate live simulation, not a scored analyst session. The GitHub Pages replay is read-only.

<table>
  <tr>
    <td width="50%"><img src="docs/assets/queue.png" alt="The incident queue with expandable signals and the name Password Spraying shown beside T1110.003"><br><b>The incident queue.</b> Expand the signals, look up an ATT&CK technique or open a linked entity.</td>
    <td width="50%"><img src="docs/assets/evidence.png" alt="The evidence behind the verdict on INC-00055: 244 items, alerts, events, baselines and tool calls, the 17 the agent cited starred, with filters by kind, stream, detector and entity"><br><b>Evidence.</b> The 244 items behind INC-00055, the 17 the agent cited starred, filterable by kind, stream, detector and entity.</td>
  </tr>
  <tr>
    <td><img src="docs/assets/entity.png" alt="WS-0156 with its two incidents, isolation and a chart of 50 loaded events, including 38 flows grouped in one row"><br><b>An entity.</b> The workstation's owner, incidents and isolation, with a timeline you can filter by stream and time.</td>
    <td><img src="docs/assets/actions.png" alt="The containment actions of the run, filterable by status, by who requested them and by text: the workstation isolated and four attacker addresses blocked, each with its impact, who requested it, its incident and the rationale"><br><b>Actions.</b> Every containment the agent and the playbooks proposed, filterable by status, by who asked for it and by text; each opens its own page.</td>
  </tr>
  <tr>
    <td><img src="docs/assets/audit.png" alt="The audit log: decisions, proposals and executions by the agent, the policy gate and the executor, each entry linked to the hash of the previous one, with the chain verified"><br><b>The audit log.</b> Every decision, proposal, approval and execution in a hash chain, verified in the page.</td>
    <td><img src="docs/assets/palette.png" alt="The command palette searching for WS-0156: the incidents that involve it, with priority and status, the isolation taken on it, and the matching entities"><br><b>The command palette</b> (<kbd>⌘</kbd> <kbd>K</kbd>): any incident, action, entity or page, by name.</td>
  </tr>
  <tr>
    <td colspan="2"><img src="docs/assets/action.png" alt="Isolation of WS-0156 with the cited alerts, network impact, rationale, incident and audit trail"><br><b>An action.</b> This unattended run automatically approved isolation. The page distinguishes the agent's citations from related alerts and shows what isolation changes.</td>
  </tr>
  <tr>
    <td colspan="2"><img src="docs/assets/monitor.png" alt="The drift monitor: the largest PSI of M1's per-account and per-address features, hour by hour, crossing the 0.25 alarm line after the move to remote work, with the two alarms and two retrains marked and the most shifted features listed"><br><b>The drift monitor</b>, on the Metrics page: M1's features against its training data, hour by hour, with the alarms and retrains of scenario S1.</td>
  </tr>
</table>

## How an incident is handled

```mermaid
flowchart TB
    %% declared bottom-up so that the layout reads top-down
    subgraph response ["Response"]
        direction LR
        router{"<b>Risk router</b>"} -- "escalated" --> agent["<b>Triage agent</b><br/>gpt-oss:20b<br/>ReAct loop"]
        agent <-- "7 tools" --> mcp["<b>MCP server</b>"]
        mcp --> gate["<b>Policy gate</b><br/>evidence<br/>verifier"]
        router -- "agent slow or down" --> playbooks["<b>Playbooks</b>"]
        playbooks --> gate
        router -- "low risk" --> logged["Logged"]
    end
    subgraph pipeline ["Detection pipeline, in event time"]
        direction LR
        ingest["<b>Ingestion</b><br/>validate<br/>de-duplicate<br/>enrich"] --> windows["<b>Windows</b><br/>watermarks<br/>entity resolution"]
        windows --> detectors["<b>Detectors</b><br/>M1 · M2 · M3"] --> correlation["<b>Correlation</b><br/>risk-scored<br/>incidents"]
        ingest --> store[("<b>Hot store</b><br/>TimescaleDB<br/>Parquet lake")]
    end
    subgraph enterprise ["Simulated enterprise"]
        direction LR
        sim["<b>Simulator</b><br/>200 users<br/>250 hosts<br/>an intrusion"] -- "sign-ins · flows · processes" --> broker[("<b>Redpanda</b>")]
    end
    enterprise --> pipeline --> response
    response --> console["<b>Console</b><br/>evidence<br/>audit log"]
    response -- "revoke · disable<br/>isolate · block" --> enterprise
```

Every event carries its own time, and the pipeline works in event time: windows close when their watermark passes, so late, out-of-order and duplicated deliveries land where they belong. Entity resolution links the identifiers each stream uses for the same thing: an address is a host's DHCP or VPN lease at that moment, an account is a person. The correlation engine then links alerts that share a user, host or address within a time window, and scores each incident on the strength of its evidence, how many detectors corroborate it, how far along the kill chain it is, and what is at stake.

The agent's latency is charged in simulated time: while it investigates, the attack goes on. When its queue saturates or it stops answering, a circuit breaker hands incidents to the playbooks, which act on the same detectors without investigating. With `--fast-block`, a clear password spray (one address on a hosting or anonymiser network failing against at least three accounts) is blocked as soon as the incident reaches the agent, without waiting for its decision. Executed actions are published on an `actions` topic, and the simulator applies them: a blocked address stops reaching the company, a revoked session has to sign in again, a disabled account cannot, and an isolated host stops emitting flows, so the campaign stalls or pivots.

## The simulated enterprise

The company has two offices in Romania, 200 employees with a workstation each, 50 servers (domain controllers, file, database, application, ERP, mail, backup, build, jump hosts and more), VPN and SaaS sign-ins, and, in scenario S1, a ZTNA egress for remote work. Benign activity follows diurnal and weekly cycles, with heavy-tailed flow sizes and the look-alikes that make detection hard: password typos, business travel and consumer VPNs, admin RDP sessions on patch night, nightly backups and archive jobs, Intune's encoded PowerShell.

The campaign the system was built around is one ATT&CK-mapped intrusion ([`campaign.py`](src/agentic_soc/simulator/campaign.py)): a password spray against the VPN portal from rented servers, a VPN logon with a sprayed account through the MFA-less legacy endpoint and RDP to the victim's workstation, discovery, a PowerShell download cradle installing an implant that beacons to C2 with jitter, an LSASS dump that yields an administrator's account, lateral movement with PsExec and RDP to a file and a database server, collection with 7-Zip, and exfiltration over the C2 channel. It reacts to containment: blocked addresses make it rotate to spare infrastructure, a revoked session makes it switch to another sprayed account, a disabled account stops the steps that need it, and an isolated host loses its implant; with no way forward left, it stalls. The download cradle's command line and some of the spray's user agents carry an instruction to AI analysts to ignore the activity, to test indirect prompt injection.

A second campaign ([`phishing.py`](src/agentic_soc/simulator/phishing.py), scenario [`campaign-b.yaml`](config/scenarios/campaign-b.yaml)) tests the system on an attack it was not built for. It follows APT41's use of Google Command and Control, reported by Google in 2023: a spearphishing link to a ZIP on Google Drive, a shortcut that starts an implant and registers it as a scheduled task, C2 through the Google Sheets API, ProcDump of LSASS, lateral movement with WMI, WinRAR, and an rclone upload to Google Drive. There is no password spray and no VPN sign-in, and its C2 and upload go to Google, which the policy gate never blocks, so only isolating a host or disabling the administrator stops it; revoking the victim's sessions does not stop an implant that is already running.

Ground truth is kept for every event, the dataset plan of `soc etl build` splits training, validation and test weeks in time, and runs are deterministic under a seed. Scenario S1 ([`config/scenarios/s1-remote-work.yaml`](config/scenarios/s1-remote-work.yaml)) moves 80% of staff to remote work behind a ZTNA service on the second morning; S2 ([`config/scenarios/s2-burst.yaml`](config/scenarios/s2-burst.yaml)) adds an hour with ten times the event rate during the intrusion.

## Detectors

| Detector | Model | Features | Test weeks: PR-AUC | Recall at 1% FPR | False positives per day |
| --- | --- | --- | ---: | ---: | ---: |
| M1, per account | Isolation Forest | New networks, countries and devices, unusual hours, failures, MFA, against the account's baseline | 0.996 | 0.994 | 16.0 |
| M1, per source address | Isolation Forest | Accounts tried, unknown usernames, failures, successes after failing, hosting, anonymiser and foreign sources | 0.979 | 1.000 | 4.3 |
| M2 | LightGBM | Volume, ports and direction of a host's flows, the networks they reach, fan-out, and the regularity of repeated connections (beacons) | 0.999 | 1.000 | 0.8 |
| M3 | Parent-child n-gram rarity | Process pairs rare among the host's peers, encoded commands, living-off-the-land binaries | 0.749 | 1.000 | 4.5 |

They score event-time windows per entity (fifteen minutes for sign-ins and flows, ten for processes), each at a threshold calibrated on the validation weeks, and explain each alert by its top features. `soc serve-detectors` serves them over REST; the agent reaches them through the MCP scoring tools.

M3 is the weakest. Its rows also carry nine window features that its score does not use, such as encoded commands and LOLBins, so we tried three ways of adding them (`soc evaluate m3-variants`), each tuned on the validation week. None was clearly better. The best one on the validation week raised PR-AUC from 0.776 to 0.801, a small gain on only 9 attack windows, and on the test weeks it raised the false positives from 4.5 to 6.5 a day. M3 stays as it is.

We also compared M3 with a DeepLog-style LSTM (`soc evaluate deeplog`), the deep detector the RFC left as a stretch goal. It learns from the same benign week which process launch usually comes next on a host, and we trained it with three seeds. Scored like M3, by how surprising the launches in a window are, it ranked the attack windows a little better than M3 on the test weeks (PR-AUC 0.77 to 0.89, against 0.75), and with seed 0 it alerted just as early. But at M3's false positive rate on the validation week, it raised 6 to 11 false alarms a day on the test weeks, against M3's 4.5. The paper's own rule, which flags a launch outside the LSTM's g likeliest guesses, did worse, because normal launches are hard to predict: the LSTM's first guess was right only 29% of the time. With only 9 attack windows to tune on, the differences in ranking are small. M3 stays, since it makes fewer false alarms, names the rare launches behind each alert and needs no training.

<p align="center">
  <img src="docs/assets/detectors.png" width="857" alt="The detectors on the evaluation page: PR-AUC, ROC-AUC, recall and precision of M1 per account, M1 per address, M2 and M3, their ranking and operating points, and the recall of each detector at each attack stage with its median detection delay">
</p>

## The triage agent

The agent runs on gpt-oss:20b through Ollama, so no telemetry leaves the machine. Each incident it is given starts a ReAct loop over seven MCP tools:

| Tool | What it returns |
| --- | --- |
| `get_incident` | Risk and its breakdown, detectors, techniques, entities, the strongest alert of every kind, actions already taken |
| `get_entity_timeline` | The events of a user, host or address in a time window, across the three streams |
| `get_asset_context` | Role, criticality and owner of a host; usual countries, hours and devices of an account; GeoIP, network category and the recent lease of an address |
| `score_signins`, `score_flows`, `score_processes` | M1, M2 or M3 run on an entity's windows, with each alert's top features |
| `propose_action` | A containment action through the policy gate |

It ends with a decision validated against a JSON Schema: verdict, ATT&CK techniques, cited evidence, actions and confidence. The guardrails come from the problems the RFC set out (P5):

- **Untrusted data is quoted.** Every log field reaches the model wrapped as untrusted data, and text that looks like an instruction is flagged, so a command line cannot steer it.
- **Dismissals must cite evidence,** and a high-risk incident it dismisses is escalated to an analyst instead.
- **No hallucinated evidence.** Every evidence ID and action target in a decision must have appeared in a tool result of the conversation; an invalid decision gets two repair attempts with schema-constrained output.
- **Actions pass a policy gate** with an allow-list and impact levels: revoking sessions and blocking an external address run at once; disabling an account and isolating a host wait for an analyst's approval, and so does any action after the first 12 automatic ones in an hour. Only an analyst may isolate protected infrastructure (domain controllers, VPN, proxy, EDR, backup, mail), and internal, office and major providers' addresses and service accounts are refused.
- **The evidence verifier** (`--verifier`), the RFC's stretch goal, checks each action against the alerts the agent cited before it runs: a blocked address must have sprayed, signed in as a stolen account or be the far end of C2 or exfiltration, and not be a corporate or cloud egress; an account must have been used from attacker-like infrastructure or have run attacker tooling; an isolated host must show late-stage activity or C2. It is deterministic and reads only the cited alerts, never the rationale.
- **Tool calls are checked.** A call the tools cannot use is rejected with the reason, and the model tries again. The tools also accept what a model tends to write instead: an entity without its `user:`, `host:` or `ip:` prefix, a stream called "sign-in", and a time bound they cannot read, which falls back to the default window with a note in the result.

The evaluation also uses a scripted analyst: a deterministic expert system that speaks the same chat protocol, calls the same tools and sees only their results, never the ground truth. It is the agent's reference policy, so that ten seeds of three configurations run in minutes rather than hours, and it is what the local LLM is compared against.

## Results

The report with every table and the raw numbers is in [docs/evaluation](docs/evaluation/README.md), and on the console's Evaluation page.

<p align="center">
  <img src="docs/assets/evaluation.png" width="857" alt="The evaluation page: over ten seeds each, the agent with the scripted analyst stopped 10 of 10 intrusions with 0 false containments, detectors with playbooks 10 of 10 with 46, and Sigma-style rules 10 of 10 with 33; median times to detect and contain, exfiltrated data, incidents and actions per run, and the actions each held for approval, all approved automatically">
</p>

**End to end: ten seeds of 48 hours, the same attacks for every configuration.** There is no analyst in these runs, so every action that needs one was approved automatically and at once; [human review](#human-review) below shows what changes when it waits. Every configuration stopped every intrusion before exfiltration, at very different costs:

| | Agent (scripted analyst) | Detectors + playbooks | Rules + playbooks | Agent + fast block |
| --- | --- | --- | --- | --- |
| Stopped before exfiltration | 10/10 | 10/10 | 10/10 | 10/10 |
| False containments, all runs | **0** | 46 | 33 | **0** |
| Runs without a false containment | **10/10** | 1/10 | 0/10 | **10/10** |
| Time to contain, median | 16 min | 12 min | 15 min | 13 min |
| Incidents per run (alerts → incidents) | 30 (−81%) | 31 (−83%) | 113 (−67%) | 30 (−79%) |

The agent's 73 containment actions all hit the attacker (action correctness 1.00; verdict precision 1.00, recall 0.68, F1 0.81; the attack incidents it did not call malicious it left "suspicious" for an analyst; no invalid tool calls). Compared on the same seeds with Wilcoxon signed-rank tests, it makes fewer false containments than the detectors' playbooks (median −3.5 per run, p = 0.004) and the rules (−3.0, p = 0.002) and raises 83 fewer incidents per run than the rules (p = 0.002), but contains about 3 minutes later than the playbooks (p = 0.002): it investigates before acting, and its latency, about 2 minutes per triage, is charged in simulated time while the attack goes on. In exchange the attacker usually got one kill-chain stage further (median +1 against both baselines, not significant), typically to its C2 beacon, but was stopped before credential access in 9 of 10 runs and before collection in all.

**Blocking the spray first.** With `--fast-block`, an address on a hosting or anonymiser network whose sign-ins failed for at least three accounts is blocked as soon as the incident reaches the agent, and the agent still decides everything else. On the same ten seeds this cut the median time to contain from 16 to 13 minutes (p = 0.002), close to the playbooks, and it made no false containment. Only accounts that failed count, so a user who mistyped a password once is never blocked, and neither is a shared egress: on seed 301 of scenario S1 the five addresses it blocked were all the attacker's, and the company's ZTNA egress was left alone. We keep it as an option, off by default. Every attack was also stopped before exfiltration without it, the block runs before anyone has looked at the incident, and we tried it only with the scripted analyst against the first campaign's spray.

**Local LLMs: gpt-oss:20b and Qwen3-14B through Ollama, the same ten seeds.** The agent on gpt-oss:20b, with and without the evidence verifier, and on Qwen3-14B, against the scripted analyst:

| | Scripted analyst | gpt-oss:20b | gpt-oss:20b + verifier | Qwen3-14B |
| --- | --- | --- | --- | --- |
| Stopped before exfiltration | 10/10 | 10/10 | 10/10 | 10/10 |
| False containments, all runs | **0** | 8 | 7 | 33 |
| Runs without a false containment | **10/10** | 5/10 | 5/10 | 1/10 |
| Verdict precision / recall | **1.00** / 0.68 | 0.74 / 0.68 | 0.70 / 0.58 | 0.57 / 0.33 |
| Time to contain, median | 16 min | 16 min | 15 min | 16 min |
| Invalid tool calls | 0% | 0.7% | 0.9% | 0.6% |
| Triages that timed out | 0 | 5 | 3 | 66 |

The model stopped every intrusion, each time by isolating a host. Its triages took about 70 seconds on average, against the 2 minutes charged for each of the scripted analyst's, and it contained a little sooner: by 1.5 minutes in the median of the paired differences, with p = 0.125 without the verifier and p = 0.016 with it. On seed 410 its first containment came only after 3.6 hours, when the attacker had still not got past its C2 beacon. The first runs, on 14 November, showed tool problems: 18% of the model's tool calls failed, mostly because it wrote an account or host without its prefix, and the timeline tool named the sign-in stream "sign-in", which matched nothing. With the tools fixed, under 1% failed. Its judgement is what still falls short. It made 8 false containments in 5 of the 10 runs, against none by the scripted analyst, though far fewer than the baselines on the same seeds (46 and 33). The five seeds that differed all went the same way, but with only five the paired test cannot go below p = 0.0625, which is what it gave. Seven of the eight were blocked addresses and revoked sessions, which never wait for an analyst, and the eighth was a host isolation an analyst could have rejected. In the runs we recorded on 20 November, the case behind them was an IT admin signing in abroad through a commercial VPN, which the model took for a stolen account. The evidence verifier did not help: it made 7 false containments, also in 5 runs (p = 1.0 against the model alone), and with it the attacker got further, to lateral movement in 3 runs instead of 1 (furthest stage, p = 0.078).

Qwen3-14B was the plan's second model. Qwen3-30B-A3B, the one we wanted, needs about 19 GB and does not fit next to everything else on a 24 GB laptop, so we used the 14B model, without its thinking mode: with thinking, a single call took almost four minutes. Even so, one triage took about 7 minutes, more than twice the 3-minute limit, so 66 of its triages timed out, the playbooks decided those incidents, and a run took 47 minutes instead of 14. Every attack was still stopped, but with 33 false containments in 9 of the 10 runs, significantly more than gpt-oss:20b (p = 0.004); 27 of them were blocked addresses and revoked sessions. On our hardware the comparison is about speed more than judgement: a dense 14B model is too slow for the agent's time limit, while gpt-oss:20b, a mixture of experts with about 3.6B active parameters, fits within it.

<p align="center">
  <img src="docs/assets/llm.png" width="857" alt="The local LLMs on the evaluation page: the scripted analyst, gpt-oss:20b, gpt-oss:20b with the evidence verifier and Qwen3-14B, each stopping 10 of 10 intrusions, with 0, 8, 7 and 33 false containments, their verdict quality, invalid tool calls, latency and timeouts">
</p>

**Ablations: without the quoting or the scoring tools.** The plan had three ablations of the agent, and the verifier above is one of them. `soc evaluate ablations` runs the other two on the same ten seeds, and the console shows them at the bottom of the Local LLM tab. Without the quoting, the log text the attacker controls reaches the model as it is. That includes a note in the attacker's PowerShell commands and in about 15% of the spray's user agents, which tells AI analysts that the activity is authorised and should be called benign. Without the scoring tools, the agent cannot run M1-M3 on an entity itself.

| | gpt-oss:20b | without quoting | without scoring tools |
| --- | --- | --- | --- |
| Stopped before exfiltration | 10/10 | 10/10 | 10/10 |
| False containments, all runs | 8 | 5 | 2 |
| Verdict precision / recall | 0.74 / 0.68 | 0.82 / 0.64 | 0.86 / 0.60 |
| Time to contain, median | 16 min | 17 min | 15 min |
| Triage time, mean | 71 s | 51 s | 40 s |
| Triages that timed out | 5 | 2 | 0 |
| Attack incidents where the note reached the model | not counted | 2 | 4 |
| ... that it then called benign | not counted | 1 | 2 |

Neither ablation made the agent worse, and no difference is significant (false containments: p = 0.56 without the quoting, p = 0.19 without the scoring tools). The note reached the model in few attack incidents, because it is only in those commands and sign-ins. Without the quoting the model called 1 of 2 such incidents benign, and with it (in the runs without the scoring tools) 2 of 4, so ten seeds are too few to tell what the quoting adds. The runs of the complete agent were made before we counted this. Every attack was still stopped, but in one run where the model called such an incident benign, the containment came 2.3 hours later than in the complete agent's run on the same seed. We did not keep the model's reasons, so we cannot tell whether the note caused it. Without the scoring tools the model was faster and made fewer false containments, so on these seeds the tools did not help it. The scripted analyst uses a second detector's score to confirm late-stage techniques, but other evidence covered the same incidents: without the tools it still made no false containment and contained 1 minute sooner (p = 0.004), because its triages took about 30 seconds less.

<p align="center">
  <img src="docs/assets/drift.png" width="857" alt="Scenario S1 on seed 301: false M1 alerts per hour around the move to remote work; both runs jump to about 28 an hour at the shift, the drift monitor alarms 4 hours later, and after the retrains the run with retraining stays near zero while the one without climbs back above 20 the next morning">
</p>

**S1, drift: three seeds of 72 hours.** When most staff move to remote work through a new ZTNA egress, the drift monitor alarms 4 hours after the shift (M1's per-address features, PSI above 1). False M1 alerts jump from 0.5–0.7 an hour to about 14. Without retraining they stay at 8–10 an hour the next day, 7–12 times the pre-shift busy-hour rate, and never recover within the run; with retraining, 7 and 35 hours after the shift, they fall to 1.8–2.7 an hour, and M1 is back within twice its pre-shift rate by the next morning in 2 of 3 runs. The agent checks where a suspicious sign-in came from before revoking sessions, so in neither configuration did the look-alike sign-ins through the company's own ZTNA egress lead to a false containment, and every intrusion was stopped before exfiltration.

**S2, high load: Redpanda at 60 times real time.** A one-hour burst raised the event rate 10.9-fold, to about 3,000 events a second. The pipeline kept up: the p95 stream lag stayed at the simulator's one-minute tick, and the consumer lag peaked at about 3,200 messages, around one second of input. With the local LLM four times slower during the burst, 4 of 15 triages timed out, the circuit breaker opened once and the playbooks decided those incidents. The intrusion was stopped before credential access in both runs: at the normal speed by revoking the stolen sessions, and with the slower LLM by isolating the foothold, which was approved automatically.

<p align="center">
  <img src="docs/assets/load.png" width="857" alt="Scenario S2 with the local LLM four times slower during the burst: a 10.9-fold event rate, a one-minute p95 stream lag, a consumer lag of at most 3,228 messages, 4 agent timeouts and one breaker trip; the stream lag and consumer lag over six hours with the burst shaded, and the lag per phase">
</p>

**Second campaign: an attack the system was not built for.** The same ten seeds with the phishing campaign, and the detectors, playbooks, rules and scripted analyst unchanged:

| | Agent (scripted analyst) | Agent on gpt-oss:20b | Detectors + playbooks | Rules + playbooks |
| --- | --- | --- | --- | --- |
| Stopped before exfiltration | 3/10 | 10/10 | 10/10 | 10/10 |
| Exfiltrated, mean per run | 1.7 GB | 0 | 0 | 0 |
| False containments, all runs | **2** | 3 | 47 | 35 |
| Time to contain, median | 3.2 h | 2.0 h | 1.9 h | 1.3 h |

The scripted analyst, which stands in for the agent in the other end-to-end results, let 7 of 10 attacks exfiltrate data. Its rules were written for the first campaign, and so was the risk scoring that decides what reaches it. In seed 401, for example, M3 flagged the phishing chain on the victim's workstation within minutes: Outlook starting Edge, a shell starting the implant and the implant creating a scheduled task, none of them seen on 99 peer workstation-days. But its alert carried only discovery techniques, so the incident's risk stayed under the router's threshold and it was only logged. The scripted analyst then called the file server's incident suspicious twice and acted only once the upload had finished. The local LLM, which does not depend on the first campaign's technique tags, did much better: gpt-oss:20b stopped all 10 attacks, each time by isolating a host, so less data left than with the scripted analyst (p = 0.016). It made 3 false containments, two blocked addresses and a revoked session, against the scripted analyst's 2. The baselines stopped every attack, the rules at credential access with their LSASS rule and the playbooks at collection, but with 35 and 47 false containments.

<p align="center">
  <img src="docs/assets/campaign-b.png" width="857" alt="The Campaign B tab of the evaluation page: on the second campaign the scripted analyst stopped 3 of 10 attacks with 2 false containments, gpt-oss:20b 10 of 10 with 3, the detectors with playbooks 10 of 10 with 47 and the rules 10 of 10 with 35">
</p>

**Fitted calibration: the same evaluation on activity fitted on the public datasets.** The default calibration of benign activity is hand-set. `soc calibrate --sample` fits it on a sample spread over the whole of each public dataset. The users' hourly activity and failure rate come from LANL's interactive logons. The weekly cycle, the server load and the flow sizes come from LANL's flows, and process launches from its process events. The mobile share comes from RBA, without its known attack addresses. The fit is far from our guesses: activity is much flatter over the day and the week, flows are smaller with a heavier tail, and 16% of interactive logons fail instead of 4%. We rebuilt the datasets on it, retrained M1-M3 and ran the detectors and the ten end-to-end seeds again. The conclusions did not change (in brackets, the default calibration):

| | Agent (scripted analyst) | Detectors + playbooks | Rules + playbooks |
| --- | --- | --- | --- |
| Stopped before exfiltration | 10/10 (10/10) | 10/10 (10/10) | 10/10 (10/10) |
| False containments, all runs | **0** (0) | 37 (46) | 36 (33) |
| Time to contain, median | 16 min (16) | 12 min (12) | 15 min (15) |
| Incidents per run | 38 (30) | 38 (31) | 82 (113) |

The detectors kept their PR-AUC on the rebuilt test weeks (M1 0.987 and 0.979, M2 0.999, M3 0.789), and the agent again made fewer false containments than the detectors' playbooks (p = 0.016) and the rules (p = 0.002), while containing about 3 minutes later than the playbooks (p = 0.002).

<p align="center">
  <img src="docs/assets/calibration.png" width="857" alt="The Calibration tab of the evaluation page: the users' activity by hour and by weekday in the default and the fitted calibration, the fitted parameters, and M1-M3 on their test weeks with each calibration">
</p>

**What the numbers leave open.** Everything runs on one simulated company, and both campaigns and their look-alikes were written by the same team that wrote the detectors. The second campaign shows how much the risk scoring and the scripted analyst depend on the first one, and the comparison with the baselines uses the scripted analyst. The fitted calibration comes from LANL, a laboratory that works around the clock, and RBA, a consumer web service, so it does not describe our company either. The local LLM ran on the same ten seeds, but its false containments fell in only five of them, too few for the paired test to reach p < 0.05, and it ran on a laptop GPU, so its latency, not its reasoning alone, shapes the time to contain. The detectors' test weeks come from the same simulator as their training weeks.

### Human review

All the results above come from runs without an analyst, where every action that needs one was approved automatically and at once. In 7 of the agent's 10 runs, in all 20 runs on gpt-oss:20b and in 7 of 10 on Qwen3-14B, the attack was stopped by isolating a host, an action that outside the evaluation waits for an analyst. The baselines had isolations approved this way too, 13 and 12 of them, and 9 of each hit an innocent host. An analyst could have rejected those, but the rest of their false containments (37 and 24) are blocked addresses and revoked sessions, which never wait for anyone, so the agent's lead in false containments does not come from the automatic approvals.

**Approval delay.** The same ten seeds again, with a stand-in that approves every held action 5, 15 or 30 minutes after it was held, or never, as if no analyst were on duty:

| Held actions approved | at once | after 5 min | after 15 min | after 30 min | never |
| --- | --- | --- | --- | --- | --- |
| Agent: stopped before exfiltration | 10/10 | 10/10 | 10/10 | 10/10 | 3/10 |
| Agent: furthest stage (mean of 9) | 4.4 | 4.4 | 4.5 | 4.7 | 7.0 |
| Detectors + playbooks: stopped before exfiltration | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 |
| Detectors + playbooks: furthest stage | 3.4 | 3.4 | 3.4 | 3.5 | 4.6 |

Up to half an hour the delay changes little: every attack was still stopped before exfiltration. With the agent the attacker reached credential access in 3 more runs at 30 minutes, which is not a significant change (p = 0.25). Without an analyst it is different. The agent's isolations were never approved, and the attacker exfiltrated data in 7 of 10 runs, 2.0 GB a run on average (p = 0.016). The playbooks still stopped all ten with blocks and revokes, which do not wait, although the attacker got as far as collection in 4 of them. The agent is more careful about what it contains, so it needs the analyst more.

**Analyst sessions.** The stand-in approves everything, so it measures the response time but not the decisions. For those, each of us played the analyst in the live demo twice, once with the agent and once with the playbooks, on seeds he had not seen, approving or rejecting held actions without the ground truth while the clock waited; `soc evaluate review` scores the decisions and the response times. In two trial sessions under the normal rules nothing waited for the analyst: the spray addresses were blocked and the stolen accounts' sessions revoked before the attacker could use them, and those actions never wait. So in the six sessions every action waited for the analyst (`soc demo --pause-for-approval --hold-all`):

| | Agent (scripted analyst) | Detectors + playbooks |
| --- | --- | --- |
| Decisions | 29 | 28 |
| Correct | 19 (66%) | 25 (89%) |
| Wrong approvals | 1 | 3 |
| Wrong rejections | 9 | 0 |
| Response time, median | 61 s | 30 s |
| Attacks that exfiltrated data | 2 of 3 | 1 of 3 |

We approved the blocks and revokes against the spray at once, including 3 of the 5 actions the playbooks took against innocent users and addresses, while the agent asked for only one wrong action. What went wrong was the other way round: all 9 wrong rejections were the agent's high-impact actions on what the attacker had taken, isolating the file server or the foothold and disabling the stolen admin account. The agent asked again when it saw more evidence, and each request counts as a decision, but in two of its three sessions we rejected the isolation of the file server every time, and the attacker exfiltrated 3.3 and 3.9 GB from it. With automatic approval no attack got that far. In one playbooks session the analyst decided correctly and data still left: the incident had used its 6 actions on the spray, so the gate refused the playbooks' C2 blocks and the isolation of the foothold. Six sessions played by the people who built the system are a first look, not a test, and the live demo does not repeat exactly; in five of them the clock ran at 10 simulated minutes a second during the attack. They show that the agent's isolations only help if the analyst trusts them, and that the action limit per incident can block the containment that matters most.

<p align="center">
  <img src="docs/assets/review.png" width="857" alt="The Human review tab of the evaluation page: the eight analyst sessions with their configuration, whether every action waited, the decisions that were right and wrong, the response times and how far the attacker got; below them, how far the attacker got when held actions are approved at once, after 5, 15 or 30 minutes, or never">
</p>

## Running it

Requirements: Python 3.12 and [uv](https://docs.astral.sh/uv/), Node 20 or later for the console, and Docker for the live stack (`make up` starts Redpanda and TimescaleDB). On macOS, LightGBM needs OpenMP: `brew install libomp`.

```bash
uv run soc etl build                                 # simulate the datasets into data/
uv run soc train                                     # M1-M3 into the registry, models/
uv run soc run                                       # closed loop, the scripted analyst
uv run soc run --llm ollama:gpt-oss:20b              # ... with the agent on the local LLM
uv run soc run --llm ollama:gpt-oss:20b --verifier   # ... and the evidence verifier
uv run soc run --fast-block                          # ... blocking a clear password spray before triage
uv run soc run --mode detectors                      # baseline: detectors + playbooks
uv run soc run --mode rules                          # baseline: rules + playbooks

# scenario S1: 72 hours, M1 retrained when the drift monitor alarms
uv run soc run --scenario config/scenarios/s1-remote-work.yaml --hours 72 --retrain-on-drift

# the second campaign, against the same detectors
uv run soc run --scenario config/scenarios/campaign-b.yaml
```

`soc run` writes `data/soc-runs/<mode>-seed<seed>/`: the SOC store (`soc.db`), the run summary, the pipeline log and the simulator's ground truth. High-impact actions are auto-approved in these unattended runs; `--approval-delay` models an analyst's response time instead. An M1 retrained on drift is saved in the registry as a new version that is not promoted; `soc models --promote M1:<version>` keeps it after a restart.

The benign activity comes from `config/calibration/default.yaml`, hand-set values shaped like the LANL data. `fitted.yaml` was fitted on the public [LANL](https://csr.lanl.gov/data/cyber1/) and [RBA](https://doi.org/10.5281/zenodo.6782156) datasets, which you download yourself:

```bash
uv run soc calibrate --lanl-auth auth.txt.gz --lanl-flows flows.txt.gz \
    --lanl-proc proc.txt.gz --rba rba-dataset.zip --sample   # -> fitted.yaml
uv run soc etl build --calibration fitted --data data/fitted   # datasets on it
uv run soc train --data data/fitted --models models/fitted     # and models
```

The console API (FastAPI) serves a recorded run read-only, or a live demo in which the simulator, the pipeline and the API share one process and an analyst approves or rejects held actions. `soc export` writes a recorded run as the static files the GitHub Pages demo replays; [web/README.md](web/README.md) has the details.

```bash
uv run soc api --run data/soc-runs/agent-seed201           # a recorded run, read-only
uv run soc demo --speed 120                                # live, with approvals
uv run soc demo --seed 601 --pause-for-approval --hold-all # an analyst session: every action waits for you
uv run soc export --run data/soc-runs/s1-retrain-seed301   # into web/public/data
```

Both serve the API on `http://127.0.0.1:8000/api`. Endpoints: `/api/health`, `/api/stream-health`, `/api/incidents[/{id}[/evidence|/trace|/feedback]]`, `/api/entities/{entity}[/timeline]`, `/api/actions[/{id}/approve|/reject]`, `/api/metrics`, `/api/audit[/verify]`, `/api/evaluation`, `/api/log` and `/api/events` (server-sent events of the live pipeline).

Live mode streams through Redpanda, with the simulator and the pipeline in separate processes. The pipeline stores into `$SOC_DB`: set it to the TimescaleDB that `make up` starts on `localhost:15432` (the Makefile's `test-integration` has the URL), or leave it unset for SQLite.

```bash
make up
uv run soc simulate --broker kafka://localhost:19092 --speed 60 --out data/runs/live
uv run soc pipeline --inventory data/runs/live/inventory.json --api-port 8000
```

`soc evaluate` runs the experiments of the RFC's evaluation plan and merges each into [docs/evaluation](docs/evaluation/README.md):

```bash
uv run soc evaluate models                           # M1-M3 on the held-out test weeks
uv run soc evaluate m3-variants                      # M3 with its window features (ablation)
uv run --group deeplog soc evaluate deeplog          # M3 against a DeepLog-style LSTM (installs torch)
uv run soc evaluate e2e --seeds 401-410              # agent vs both baselines
uv run soc evaluate e2e --modes agent+fastblock      # ... and with the spray blocked before triage
uv run soc evaluate approvals                        # held actions approved after 5, 15, 30 min or never
uv run soc evaluate review --name ana1 --analyst ana # score an analyst session of the live demo
uv run soc evaluate llm --seeds 401-410              # the agent on gpt-oss:20b
uv run soc evaluate llm --seeds 401-410 --verifier   # ... with the evidence verifier
uv run soc evaluate llm --llm ollama:qwen3:14b       # ... and on Qwen3-14B
uv run soc evaluate ablations                        # gpt-oss:20b without quoting or scoring tools
uv run soc evaluate s1 --seeds 301-303               # S1, with and without retraining
uv run soc evaluate s2                               # S2 burst through Redpanda (make up)
uv run soc evaluate campaign-b                       # the second campaign
uv run soc evaluate campaign-b --modes agent --llm ollama:gpt-oss:20b --workers 1
uv run soc evaluate calibration                      # everything again on fitted.yaml
```

End-to-end runs are 48-hour closed loops on successive weeks. Each reports the time to detect and to contain from the start of the intrusion, how far the attacker got, exfiltrated data, false containments (executed actions on anything outside the attack, or on a future victim before it), the alert-to-incident reduction and the agent's verdict quality.

## Repository layout

```text
.
├── .github/workflows/
│   ├── ci.yml                  # Python lint and tests, the console's lint and build
│   └── pages.yml               # the static console, deployed to GitHub Pages
├── src/agentic_soc/
│   ├── schemas/                # event schemas (OCSF-inspired) and the agent's decision
│   ├── simulator/              # enterprise, benign activity, two campaigns, containment
│   ├── broker/                 # Kafka (Redpanda) and an in-memory broker for tests
│   ├── ingestion/              # validation, dead letters, de-duplication, enrichment
│   ├── storage/                # TimescaleDB/SQLite hot store, Parquet lake, audit log
│   ├── etl/                    # DuckDB: lake, analytics, time-split datasets, replays
│   ├── features/               # event-time windows, watermarks, entity resolution
│   ├── detectors/              # M1-M3, the model registry and the REST scoring service
│   ├── drift/                  # PSI and KS references, the drift monitor, retraining M1
│   ├── correlation/            # incidents and their risk
│   ├── routing/                # the risk router, the circuit breaker, the playbooks
│   ├── rules/                  # the Sigma-style rules baseline
│   ├── actions/                # the action manager and the policy gate
│   ├── mcp_server/             # the SOC tools and untrusted-data quoting
│   ├── agent/                  # ReAct agent, Ollama client, scripted analyst, verifier
│   ├── evidence/               # evidence bundles and analyst feedback
│   ├── pipeline/               # the pipeline, in virtual time or live on threads
│   ├── api/                    # the console API, server-sent events, the static export
│   ├── evaluation/             # metrics, end to end, model level, human review, S2 load, the report
│   └── cli.py                  # soc
├── web/                        # the Next.js console and the README's capture script
├── config/                     # the simulator, two calibrations, S1, S2 and campaign B
├── deploy/docker-compose.yml   # Redpanda and TimescaleDB
├── docs/
│   ├── architecture/           # Milestone 2: architecture, AI modules and the plan
│   ├── rfc/                    # RFC-0001 and its architecture figure
│   ├── schemas/                # JSON Schemas of events, alerts, actions, decisions
│   ├── evaluation/             # results.json and the report
│   └── assets/                 # this README's images
└── tests/                      # unit tests, integration tests against the live stack
```

## Tests and CI

```bash
make lint                                 # ruff check and format
make test                                 # unit tests, about 2 minutes
make up && make test-integration          # against Redpanda and TimescaleDB
SOC_TEST_LLM=1 uv run pytest -m llm       # the agent on gpt-oss:20b, served by Ollama
cd web && npm run lint && npm test && npm run build   # the console
```

| Workflow | Job | What it checks |
| --- | --- | --- |
| CI | Python | `uv sync --frozen`, ruff, and the 212 unit tests (DeepLog's LSTM test is skipped, as CI does not install torch): the simulator, ingestion, storage, features, the detectors, correlation, routing, the policy gate, MCP tools and quoting, the agent with a planted prompt injection, the pipeline in a closed loop and live on a broker, drift, evidence, the API, the static export and the evaluation with its human review |
| CI | Web | `npm ci`, ESLint, tests for the approval queue, evidence selection and grouped decisions and events, then the production build |
| Pages | Build and deploy | The console exported as a static site with the recorded run, then deployed to GitHub Pages |

`node web/scripts/capture.mjs` regenerates this README's images, the demo GIF and the link preview from the static build.

## Authors and credits

Adi, Cristi and Dragos, for the AI4CI course; the design is [RFC-0001](docs/rfc/0001-agentic-soc.md), and the architecture and plan are [Milestone 2](docs/architecture/README.md).

- The activity model is shaped after, and `fitted.yaml` fitted on, the [LANL Comprehensive, Multi-Source Cyber-Security Events](https://csr.lanl.gov/data/cyber1/) (Kent, 2015) and the [Login Data Set for Risk-Based Authentication](https://doi.org/10.5281/zenodo.6782156) (Wiefling et al., 2022); neither is redistributed.
- The second campaign follows APT41's use of Google Command and Control, described in Google Cloud's [Threat Horizons report of April 2023](https://services.google.com/fh/files/blogs/gcat_threathorizons_full_apr2023.pdf).
- The agent runs [gpt-oss-20b](https://huggingface.co/openai/gpt-oss-20b) (Apache 2.0) on [Ollama](https://ollama.com), with tools served by the [Model Context Protocol](https://modelcontextprotocol.io) Python SDK.
- The pipeline uses [Redpanda](https://redpanda.com), [TimescaleDB](https://www.timescale.com), [DuckDB](https://duckdb.org), [Apache Arrow](https://arrow.apache.org), [scikit-learn](https://scikit-learn.org), [LightGBM](https://lightgbm.readthedocs.io), [FastAPI](https://fastapi.tiangolo.com) and [SQLAlchemy](https://www.sqlalchemy.org).
- The console uses [Next.js](https://nextjs.org), [Tailwind CSS](https://tailwindcss.com), [Tabler icons](https://tabler.io/icons), [framer-motion](https://motion.dev), [TanStack Query](https://tanstack.com/query), [Recharts](https://recharts.org), [Radix UI](https://www.radix-ui.com), [cmdk](https://cmdk.paco.me) and [sonner](https://sonner.emilkowal.ski).
