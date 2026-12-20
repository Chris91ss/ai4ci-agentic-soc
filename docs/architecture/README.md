# Milestone 2: Architecture and implementation plan

**Authors:** Adi, Cristi, Dragos | **Course:** AI4CI | **Date:** November 2026, revised in December after the Milestone 2 feedback

This document describes the architecture of Agentic SOC and our plan until the final presentation. It builds on our proposal, [RFC-0001](../rfc/0001-agentic-soc.md).

**Status.** We started implementing early, so most of the architecture described here already works end to end (see the commits from 13-15 November). A recorded run can be explored in the [live demo](https://chris91ss.github.io/ai4ci-agentic-soc/), and our first results are in [docs/evaluation](../evaluation/README.md). Because of this, the plan in section 7 is mostly about evaluating the system properly and finishing the parts that are still missing.

## 1. Problem and industrial context

A Security Operations Center (SOC) has to decide quickly whether small signals coming from different systems add up to an attack. In a company, sign-ins, network traffic and activity on the computers are logged by different tools, and an intrusion usually leaves only weak traces in each of them, minutes or hours apart. Analysts receive thousands of alerts per day, most of them false positives, so real attacks are often missed or found too late.

We build a SOC for a simulated company, Example Corp. It has 200 employees, each with a workstation, in two offices (Cluj-Napoca and Bucharest), and 50 servers: domain controllers, file, database and application servers, mail and backup servers, and a DMZ with web servers and the VPN gateway. A simulator generates the company's logs and hides one multi-step attack among the normal activity. Our system has to detect the attack, investigate it with an LLM agent and contain it. Containment actions are sent back to the simulator, so blocking the attacker really changes what happens next, and because the data is simulated we always know the ground truth.

### Stakeholders

- **SOC analysts** want fewer alerts and evidence they can check. They get incidents instead of raw alerts, together with the agent's investigation, and they approve or reject risky actions.
- **Incident responders and the SOC lead** want the attack contained before any data is stolen, and a record of what was done and why (the audit log).
- **Employees and IT** should not be locked out by mistake. False containments are our main cost metric, and high-impact actions need an analyst's approval.
- **ML engineers** need to know when a model stops working, so we have a drift monitor and versioned models that can be rolled back.
- **Management and compliance** care about where the data goes. The LLM runs locally, so log data never leaves the company.

### Decisions the system supports

1. Is the activity in this time window anomalous? (detectors M1, M2 and M3)
2. Which alerts belong to the same incident, and how risky is it? (correlation)
3. Should the agent investigate the incident now? (risk router)
4. Is it really an attack, and what should be contained? (triage agent)
5. Is the proposed action allowed to run? (evidence verifier, policy gate, analyst)
6. Is model M1 still valid? (drift monitor)

## 2. Data sources

All the data processed by the system comes from our simulator. Public datasets are used only offline, to make the simulator realistic.

| Stream (topic) | Produced by | Main fields | Volume in a 48 h run |
| --- | --- | --- | --- |
| Sign-ins (`signin`) | identity provider: VPN, SSO, Windows logons | user, source IP, application, logon type, result, MFA, user agent, device, country | about 10k (200 per hour, up to 600) |
| Network flows (`flow`) | firewall and flow sensors | source and destination IP and port, protocol, duration, bytes and packets in each direction, firewall action | about 280k (5,800 per hour, up to 13,000) |
| Processes (`process`) | EDR agent on each host | host, user, process and parent process, command line, path, integrity level | about 125k (2,600 per hour, up to 6,900) |

Activity follows working hours and weekdays, while servers stay busy at night with backups and batch jobs. The streams are not clean: events arrive with a delay (a median of 2 s for sign-ins, 15 s for flows and 4 s for processes), a few arrive up to an hour late, some are duplicated, some producers have clock skew, and a small fraction of messages is malformed. Some older producers still use version 0.9 of the sign-in and flow schemas. All schemas are in [docs/schemas](../schemas).

Other data:

- **Inventory:** users with their roles and privileges, hosts with their role, network zone and criticality, the office IP ranges, DHCP and VPN leases, and GeoIP information.
- **Ground truth:** the simulator labels every attack event with its stage and its ATT&CK technique. We use the labels to train M2 and to evaluate the system. The agent never sees them.
- **Public datasets:** the [LANL multi-source dataset](https://csr.lanl.gov/data/cyber1/) and the [RBA login dataset](https://doi.org/10.5281/zenodo.6782156). The `soc calibrate` command fits the simulator's activity profiles and distributions on them. The default calibration has hand-set values with the same shape. A second one, `fitted.yaml`, was fitted on a sample spread over the whole of each file, and section 6 repeats the evaluation on it.
- **Analyst feedback:** verdicts entered in the console (true or false positive), used for false-positive statistics per detector and for retraining.

How new data enters the system:

1. The simulator runs in one-minute steps and generates events with their event time.
2. Each event gets an arrival time (with delays, duplicates and clock skew) and is published to its topic on Redpanda, a Kafka-compatible broker.
3. Ingestion checks each event against its schema and sends invalid ones to a dead-letter topic. It removes duplicates, normalises user and host names, adds information from the inventory and writes the event to the hot store.
4. The event is added to a window of 10 or 15 minutes for its account, IP address or host. Windows are based on event time and close when the watermark passes their end; a late event reopens its window.
5. In live mode the simulator publishes to Redpanda in accelerated real time. For the evaluation we run the same pipeline in simulated time, which is much faster and gives the same result for the same seed.

## 3. System architecture

The AI components are marked in purple in all the diagrams.

```mermaid
flowchart TB
    public[("<b>Public datasets</b><br/>LANL, RBA")]
    enterprise["<b>Simulated company</b><br/>200 employees<br/>250 hosts"]
    subgraph soc ["Agentic SOC (our system)"]
        direction LR
        broker[("<b>Redpanda</b><br/>event topics")] --> pipeline["<b>SOC pipeline</b><br/>ingestion<br/>detection<br/>correlation<br/>response"] --> stores[("<b>Storage</b><br/>hot store<br/>lake, models<br/>audit log")] --> console["<b>Console</b><br/>FastAPI<br/>Next.js"]
    end
    ollama(["<b>Ollama</b><br/>gpt-oss:20b<br/>runs locally"])
    analyst(["<b>SOC analyst</b><br/>browser"])
    public -. "calibration<br/>(offline)" .-> enterprise
    enterprise -- "sign-ins, flows,<br/>processes" --> soc
    soc -- "containment<br/>actions" --> enterprise
    soc <-- "chat API" --> ollama
    soc <-- "REST, SSE" --> analyst
    classDef ai stroke:#a371f7,stroke-width:3px
    class pipeline,ollama ai
```

*Figure 1. Our system and what it interacts with.*

The system we build contains the broker, the SOC pipeline, the storage and the console. The simulated company, the analyst, Ollama and the public datasets are outside of it. In a real company the identity provider, the firewall and the EDR would publish to the same topics, and the rest of the pipeline would stay the same. We also treat the log data as untrusted: fields like command lines and user agents can be controlled by an attacker, so the LLM only receives them as quoted data.

```mermaid
flowchart TB
    %% declared in reverse order, so that GitHub draws it top-down with M1 on the left
    subgraph detect ["Detection"]
        direction LR
        m1["<b>M1</b> sign-ins<br/>Isolation Forests"]
        m2["<b>M2</b> flows<br/>LightGBM"]
        m3["<b>M3</b> processes<br/>n-gram rarity"]
        corr["<b>Correlation</b><br/>incidents<br/>and risk"]
        m3 --> corr
        m2 --> corr
        m1 --> corr
    end
    subgraph feat ["Features (event time)"]
        direction LR
        windows["<b>Windows</b><br/>watermarks<br/>late events"] --> rows["<b>Feature rows</b><br/>per account,<br/>IP or host"]
    end
    subgraph ingest ["Ingestion"]
        direction LR
        topics[("<b>Topics</b><br/>signin, flow,<br/>process")] --> validate["<b>Validate</b><br/>schemas<br/>0.9 and 1.0"] --> dedup["<b>De-duplicate</b><br/>normalise"] --> enrich["<b>Enrich</b><br/>inventory<br/>GeoIP, leases"]
        validate -- "invalid" --> dlq[("<b>Dead letters</b>")]
    end
    hot[("<b>Hot store</b><br/>TimescaleDB")]
    ingest --> feat --> detect
    enrich --> hot
    corr --> hot
    classDef ai stroke:#a371f7,stroke-width:3px
    class m1,m2,m3 ai
```

*Figure 2. Detection: from the event topics to incidents.*

After ingestion, every closed window becomes a feature row for one of the detectors. If its score passes the detector's threshold, it becomes an alert with the most important features and the matching ATT&CK techniques. The correlation engine groups alerts that share a user, host or IP address within 6 hours into incidents. The risk of an incident depends on how strong its alerts are, how many detectors agree, how far the attack has progressed and how critical the affected hosts and accounts are.

```mermaid
flowchart TB
    incident["<b>Incident</b><br/>risk 0.5 or more"] --> router{"<b>Risk router</b>"}
    router -- "by priority" --> agent["<b>Triage agent</b><br/>ReAct loop<br/>max 12 steps"]
    router -- "timeout, full queue<br/>or breaker open" --> playbooks["<b>Playbooks</b>"]
    agent <-- "chat" --> llm(["<b>gpt-oss:20b</b><br/>Ollama"])
    agent <-- "MCP" --> mcp["<b>MCP server</b><br/>7 tools"]
    mcp --> det["<b>Detectors</b><br/>REST"]
    mcp --> store[("<b>Hot store</b>")]
    agent -- "decision<br/>(JSON)" --> verifier["<b>Evidence verifier</b>"]
    verifier --> gate{"<b>Policy gate</b>"}
    playbooks --> gate
    gate -- "low impact" --> manager["<b>Action manager</b>"]
    gate -- "high impact" --> approval(["<b>Analyst</b><br/>approve or reject"])
    approval --> manager
    manager -- "actions topic" --> sim["<b>Simulated company</b>"]
    manager --> audit[("<b>Audit log</b>")]
    classDef ai stroke:#a371f7,stroke-width:3px
    class agent,llm,det ai
```

*Figure 3. Response: from an incident to containment.*

Incidents with a risk below 0.5 are only logged. The others wait in the agent's queue, ordered by priority. The agent can only read data and act through the tools of the MCP server. Its actions go through the evidence verifier and the policy gate, and the playbooks' actions go through the policy gate as well. Low-impact actions (revoking sessions, blocking an external IP) run immediately, while high-impact ones (disabling an account, isolating a host) wait for an analyst. Section 6 lists the exact rules. Executed actions are published on the `actions` topic, and the simulator applies them. Every step is written to an audit log protected by a hash chain.

**Interfaces.**

- Event topics (`signin`, `flow`, `process`) and the `actions` topic on Redpanda, with JSON messages and versioned schemas.
- Detector service: REST, `POST /score/M1` (and M2, M3).
- MCP server with 7 tools for the agent: `get_incident`, `get_entity_timeline`, `get_asset_context`, `score_signins`, `score_flows`, `score_processes` and `propose_action`.
- LLM: Ollama's chat API with tool calling. The final decision has to match a JSON schema.
- Console: a FastAPI backend (REST and server-sent events) and a Next.js frontend.

**Storage.**

- Hot store: TimescaleDB (SQLite in tests and recorded runs) for events, alerts, incidents, decisions, actions, evidence and the audit log.
- Lake: Parquet files queried with DuckDB, used for training data and replays.
- Model registry: one folder per model version and a pointer to the version in use.

Everything runs on a single laptop: Redpanda and TimescaleDB in Docker, the pipeline and the API in Python, the LLM in Ollama and the console in a browser.

**Main design decisions.**

- *A simulator instead of a fixed dataset.* Containment has to change what the attacker does next, which is impossible with recorded data, and we get the ground truth for free.
- *A broker and event-time windows.* Like in a real SOC, the streams arrive late and out of order, and the results should not depend on the order of arrival.
- *One small model per stream.* The streams have different meanings and rates (about 27 flows for every sign-in), and small models are fast, easy to explain and can be retrained separately.
- *Correlation before the LLM.* The LLM needs a few seconds per step, so instead of about 180 alerts per run it only gets the risky incidents (out of about 30).
- *A local LLM.* Security logs contain personal data that should not leave the company. A local model also has no cost per call, and its version does not change between experiments.
- *Deterministic guardrails.* LLM agents can be manipulated through prompt injection and can invent evidence, so the final checks are normal code that we can test.

## 4. AI decision takers

### M1: sign-in anomalies (Isolation Forest)

- **Input:** a 15-minute window of one account's sign-ins, described by 25 features, most of them compared with the account's usual behaviour (new country, new device, unusual hour, failed attempts, legacy authentication). A second model looks at each external IP address, with 16 features (how many accounts it tried, unknown usernames, hosting or anonymiser networks).
- **Output:** an anomaly score. An alert is raised above a threshold chosen for 0.2% false positives per account and 0.5% per IP address on the validation data.
- **Why:** account misuse comes without reliable labels and the next attack will look different, so an unsupervised model fits. Password spraying is hard to see for a single account (one failed attempt each) but obvious from the source IP, which is why we have the second model.

### M2: network flows (LightGBM)

- **Input:** the flows of one source IP over 15 minutes, one row for each destination and port, with 47 features: traffic volume, ports, direction, type of destination, time of day, and beaconing features (for example how regular the connections to a destination are).
- **Output:** the probability that the traffic belongs to the attack, with the contribution of each feature as an explanation.
- **Why:** for flows we do have labelled attack traffic from the training weeks. The data is tabular and very imbalanced, and gradient boosting handles that well, is fast and is easy to explain.

### M3: process rarity (n-grams)

- **Input:** the processes started on one host over 10 minutes, as parent-child pairs (for example `cmd.exe` starting `whoami.exe`). For each pair, the model checks how rare it is on similar hosts: workstations of the same role, or servers with the same function.
- **Output:** a rarity score and an alert, explained by its rarest pairs and by how many similar hosts run them on a normal day.
- **Why:** attacker tools are rare for a given kind of host, analysts can understand the explanation, and no labels are needed. We compared M3 with a DeepLog-style LSTM, the stretch goal of the RFC, and kept M3 (section 8).

### Triage agent (gpt-oss:20b)

- **Input:** the incident ID with its risk, and then whatever the agent requests through the tools: incident details, the timeline of a user, host or IP, asset context and detector scores. Text that comes from the logs is marked as untrusted.
- **Output:** a decision that must match a JSON schema: a verdict (malicious, suspicious or benign), ATT&CK techniques, the IDs of the evidence it relied on, up to three containment actions, a confidence and a short explanation. The agent has at most 12 steps per incident.
- **Why:** like an analyst, it can combine evidence from all three streams and decide what to look at for each incident. gpt-oss:20b is a mixture-of-experts model (21B parameters, about 3.6B active per token) that runs on a laptop. We don't fine-tune it, because there are no labelled triage examples to train on.

For the experiments with many runs we also use a "scripted analyst": a rule-based stand-in for the LLM that uses the same tools and returns decisions in the same format. It is fast and deterministic, so we can run 10 seeds of every configuration.

The AI components are surrounded by deterministic ones:

- **Risk router:** incidents below risk 0.5 are only logged; the others are queued for the agent (at most 25). If the agent doesn't answer within 3 minutes, a playbook decides instead, and after 3 failures in a row a circuit breaker sends all incidents to the playbooks for 15 minutes.
- **Playbooks:** fixed SOAR-style rules, for example "beaconing to an external IP: block the IP and isolate the host". They are used when the agent is not available, and in the baselines.
- **Evidence verifier (optional):** rejects an action if the alerts the agent cited don't justify it. For example, an IP address is only blocked if the cited alerts show that it sprayed passwords, used a stolen account or was the attacker's C2 server.
- **Policy gate:** a list of allowed actions, protected servers and addresses that can't be blocked automatically, and limits (6 actions per incident, 12 automatic actions per hour).
- **Drift monitor:** every hour it compares M1's features from the last 24 hours with the training data (PSI). If two features are above 0.25 in two checks in a row, it raises an alarm.

## 5. Training and inference

```mermaid
flowchart TB
    sim["<b>Simulator</b><br/>seeded"]
    subgraph offline ["Offline: soc etl build, soc train"]
        direction LR
        plan["<b>Dataset plan</b><br/>history, train<br/>validation, test"] --> lake[("<b>Parquet lake</b><br/>DuckDB<br/>feature tables")] --> fit["<b>Fit M1-M3</b><br/>earlier weeks"] --> thresholds["<b>Thresholds</b><br/>validation week"]
    end
    registry[("<b>Model registry</b><br/>versions<br/>current.json")]
    subgraph online ["Online: soc run, soc pipeline"]
        direction LR
        load["<b>Load</b><br/>current versions"] --> score["<b>Score</b><br/>closed windows"]
        monitor["<b>Drift monitor</b><br/>hourly PSI"] -- "alarm" --> retrain["<b>Retrain M1</b><br/>last 24 h"] -- "replace" --> score
    end
    alerts["<b>Alerts</b><br/>to correlation"]
    sim -- "7 periods" --> offline -- "save, promote" --> registry -- "load" --> online --> alerts
    classDef ai stroke:#a371f7,stroke-width:3px
    class fit,score,retrain ai
```

*Figure 4. Training happens offline; the pipeline loads the models from the registry.*

**Where training happens.** All detectors are trained offline on a laptop CPU, no GPU needed. `soc etl build` simulates seven periods into a Parquet lake and builds the feature tables with DuckDB, which takes about 7 minutes. `soc train` then trains M1, M2 and M3. The periods are split in time so that no model learns from the future: one week of normal activity (for the baselines and the unsupervised models), three 48-hour periods with an attack (to train M2), one validation period (for the thresholds) and two test periods (for the model-level metrics).

**How models are stored and loaded.** Each training run saves a new version in `models/<detector>/<version>/`: the model itself (the Isolation Forests, the LightGBM model or the n-gram counts) and a `meta.json` file with the thresholds and validation results. A `current.json` file points to the version in use, and `soc models --promote` can switch back to an older one. The pipeline and the detector service load the current versions when they start. Models and data are not committed to Git, since they can be rebuilt from the seeds.

**During operation.** Every closed window is scored, and becomes an alert if it passes the threshold. The agent can also run the detectors on any user, host or IP through its scoring tools. When the drift monitor raises an alarm and retraining is enabled, M1 is retrained 3 hours later on the last 24 hours of sign-ins, leaving out events from confirmed attacks, and the new model replaces the running one. The retrained model is also saved in the registry as a new version, but it is not promoted: an operator decides with `soc models --promote` whether to keep it after a restart.

**The LLM.** We don't train it. It is downloaded with `ollama pull gpt-oss:20b` and runs locally with a temperature of 0.1 and a 16k context. The prompt, the tool definitions and the decision schema are in [agent/prompts.py](../../src/agentic_soc/agent/prompts.py). We also ran the agent on Qwen3-14B (`ollama pull qwen3:14b`), without its thinking mode, which was too slow on our laptop.

```mermaid
---
config:
  sequence:
    diagramMarginX: 160
    width: 110
    actorMargin: 30
---
sequenceDiagram
    autonumber
    participant A as Triage agent
    participant L as gpt-oss:20b
    participant M as MCP server
    participant D as Detectors
    participant G as Guardrails
    Note over A: incident from the router
    loop at most 12 steps
        A->>L: messages and tools
        L-->>A: tool call
        A->>M: call the tool
        opt scoring tools
            M->>D: POST /score
            D-->>M: scores, top features
        end
        M-->>A: result (log text quoted)
    end
    L-->>A: decision (JSON)
    Note over A: schema check,<br/>max 2 repairs
    A->>G: actions and evidence
    Note over G: verifier,<br/>policy gate,<br/>analyst approval,<br/>audit log
```

*Figure 5. One triage.* If a tool call is invalid, the agent gets the error back and can try again. If the final decision doesn't match the schema or cites IDs that no tool returned, it gets at most two attempts to fix it.

## 6. Evaluation

All results are in [docs/evaluation](../evaluation/README.md). The numbers below come from the re-run on 20 November (section 8), the human review runs on 17 December, the S2 and local LLM runs on 18 December, and the second campaign, the fitted calibration, Qwen3, the ablations and the analyst sessions on 19 December.

**Baselines.**

- *Rules + playbooks:* 12 SIEM-style rules (password spraying, brute force, LSASS dumps, PsExec, large uploads and others), the same correlation, and the playbooks decide.
- *Detectors + playbooks:* M1-M3 and the same correlation, but without the agent.

We compare both with our system, with and without the evidence verifier.

**Which actions need an analyst.** The policy gate checks every action that the agent or a playbook proposes. It runs the action at once, holds it for an analyst, or refuses it. The rules are the same in all experiments and in the live demo, except in the analyst sessions (below):

| Action | Impact | What the gate does | Refused for |
| --- | --- | --- | --- |
| Revoke an account's sessions | low | runs it at once | service and system accounts |
| Block an IP address | low | runs it at once | internal and office addresses, big cloud and SaaS providers |
| Disable an account | high | holds it for an analyst | service and system accounts |
| Isolate a host | high | holds it for an analyst | protected servers: domain controllers, EDR, VPN, proxy, monitoring, backup, WSUS and mail |

Three more rules apply. After 12 automatic actions within one hour, every further action is also held for an analyst, so a confused agent cannot lock out half the company. The agent and the playbooks can take at most 6 actions per incident. A protected server can only be isolated when an analyst asks for it, which the console does not offer yet, so in our runs no protected server is ever isolated.

**Evaluation data.**

- Model level: two held-out test periods, 4 days in total.
- End to end: 10 simulated 48-hour runs (seeds 401-410), each with a different attack timing. All configurations use the same seeds, so we can compare them in pairs with a Wilcoxon signed-rank test. The agent ran on all 10 seeds both as the scripted analyst and on gpt-oss:20b.
- S1, drift: 3 runs of 72 hours in which most employees switch to working from home on the second day.
- S2, load: a run through Redpanda with 10 times the normal event rate for one hour during the attack, once with the normal LLM speed and once with an LLM 4 times slower.
- Second campaign: the 10 end-to-end seeds with an attack the system was not built for (section 8), against the detectors, playbooks, rules and scripted analyst of the first campaign, unchanged, and with gpt-oss:20b.
- Fitted calibration: the datasets rebuilt on the calibration fitted on LANL and RBA, M1-M3 retrained on them, and the detectors and the 10 end-to-end seeds again.
- Ablations: the 10 end-to-end seeds with the agent on gpt-oss:20b without the quoting or without the scoring tools, and with the scripted analyst without the scoring tools.
- Analyst sessions: six live demo runs on seeds 601-606, each played by one of us who has not seen it before.

**Human review.** In a real SOC an analyst approves the high-impact actions, so the results also depend on how fast the analyst answers and whether the decision is right. We keep three kinds of results apart, each with its own table in the report:

1. *Automatic approval.* None of the experiments above has an analyst. Every held action is approved automatically and at once, which is the best case for containment, so these results do not measure analyst decisions or response time. Every run also records how many actions needed approval and whether one of them stopped the attack. The action that stopped the attack was the isolation of a host in 7 of the agent's 10 end-to-end runs, in all 20 runs on gpt-oss:20b and in 7 of 10 on Qwen3-14B. The baselines had their isolations approved this way too, 13 and 12 of them, and 9 of each hit an innocent host.
2. *Approval delay.* The 10 end-to-end seeds again, for the agent and for the detectors with playbooks, but a stand-in approves every held action 5, 15 or 30 minutes after it was held, or never (no analyst on duty). This measures what a slow analyst costs. It still does not measure decisions, because the stand-in approves everything.
3. *Analyst sessions.* Each of us plays the analyst in the live demo twice, once with the agent and once with the detectors and playbooks, without seeing the ground truth, and approves or rejects every held action in the console. The simulation clock stops while an action waits, so a session measures the decisions and the response time, not the attack. A decision is correct when the analyst approves an action on something the attacker used, or rejects an action on anything else. In the sessions every action waits for the analyst, not only the high-impact ones, because in two trial sessions under the normal rules nothing waited (section 8).

**Expected outputs.** For each incident: the verdict, the cited evidence, the actions and the agent's full trace. For each run: a summary, the pipeline log and the ground truth of the attack. For each experiment: a JSON file with the results and the report.

**Metrics and results.**

| Level | Metrics | Results so far |
| --- | --- | --- |
| Detectors | PR-AUC, recall at 1% false positives, false positives per day, detection delay | PR-AUC 0.996 (M1 per account), 0.979 (M1 per IP), 0.999 (M2), 0.749 (M3) |
| Agent | verdict precision and recall, correct actions, invalid tool calls, latency | scripted analyst: precision 1.0, recall 0.68; gpt-oss:20b: precision 0.74, recall 0.68, 0.7% invalid tool calls; Qwen3-14B: precision 0.57, recall 0.33, 66 timeouts |
| End to end, automatic approval | attacks stopped before exfiltration, time to detect and to contain, false containments, alert reduction | all three configurations stopped 10 of 10 attacks; 0 false containments for the agent with the scripted analyst and 8 with gpt-oss:20b, against 46 and 33 for the baselines; 81% fewer items for the analysts |
| Approval delay | the same, and the actions still waiting at the end of the run | with approvals after up to 30 minutes every attack was still stopped before exfiltration; with no analyst the agent stopped 3 of 10 attacks, the playbooks all 10 |
| Analyst sessions | correct decisions, wrong approvals and rejections, response time | six sessions with every action waiting: 57 decisions, 77% correct (66% with the agent, 89% with the playbooks); all 9 wrong rejections were the agent's isolations or account disables; 3 of 6 attacks exfiltrated data, against none with automatic approval |
| S1 (drift) | time to the alarm, false alerts per hour, with and without retraining | alarm after 4 hours; false alerts went from under 1 to about 14 per hour, then back to about 2 with retraining (8 to 10 without) |
| S2 (load) | stream lag, agent timeouts, circuit breaker | stream lag stayed at about one minute; with the slower LLM, 4 of 15 triages timed out, the playbooks took over and the attack was still stopped |
| Ablations | the same as end to end, and how often the attacker's note reached the model | every attack stopped; gpt-oss:20b made 5 false containments without the quoting and 2 without the scoring tools, against 8 (not significant); the note reached it in 2 and 4 attack incidents, and it called half of them benign |
| Second campaign | the same as end to end | the scripted analyst stopped 3 of 10 attacks and gpt-oss:20b all 10 (3 false containments); the detectors and the rules stopped all 10, with 47 and 35 false containments |
| Fitted calibration | the same as model level and end to end | PR-AUC 0.987, 0.979, 0.999 and 0.789; all three configurations stopped 10 of 10 attacks; 0 false containments for the scripted analyst against 37 and 36 |

With the scripted analyst, the agent made significantly fewer false containments than both baselines (p = 0.004 and p = 0.002), but it contained the attack about 3 minutes later than the detectors with playbooks. This advantage does not come from the automatic approvals: of the baselines' 46 and 33 false containments, only 9 each were isolations that an analyst could have rejected. But the agent depends on the analyst more than the playbooks do. It stops most attacks by isolating a host, which waits for an analyst, while the playbooks block addresses and revoke sessions straight from the alerts, and those actions never wait.

**Failure scenarios.**

- **Prompt injection.** The attacker hides instructions for "AI analysts" in command lines and user agents. Log text reaches the LLM only as quoted data, decisions have to cite evidence, and the gate and verifier are normal code. The injection is part of every simulated attack. Without the quoting, these instructions reached gpt-oss:20b in only 2 attack incidents over the 10 seeds, and it called 1 of them benign. With the quoting, in the runs without the scoring tools, it was 2 of 4. That is too few to show what the quoting adds, and every attack was still stopped.
- **An attack the system was not built for.** The detectors, the risk scoring and the scripted analyst were built around the first campaign. On the second one M3 saw the phishing chain on the workstation within minutes, but its alert only had discovery techniques, so the incident's risk stayed under the threshold and it was only logged. The scripted analyst stopped 3 of 10 attacks, and gpt-oss:20b, which does not rely on these technique tags, stopped all 10.
- **The LLM is slow or down.** Timeouts, the queue limit and the circuit breaker hand incidents to the playbooks (tested in S2). Qwen3-14B needed about 7 minutes per incident on our laptop, so 66 of its triages timed out and the playbooks decided those incidents.
- **Benign drift.** In S1 the move to remote work makes M1 raise many false alerts, and employees now connect through a new cloud (ZTNA) address. The drift monitor and retraining reduce the false alerts. Blocking that address would cut off the whole company, so the agent only blocks addresses from hosting or anonymiser networks, and the evidence verifier refuses cloud and office addresses. There were no false containments in S1.
- **False containment.** An innocent user or host could be blocked. High-impact actions need an analyst, and we count false containments in every run (over the 10 seeds, 0 for the scripted analyst, 8 for gpt-oss:20b and 7 with the verifier). Only one of the local model's in each configuration was an isolation. The others were blocks and revokes, which never wait for an analyst. In the analyst sessions we caught 2 of the playbooks' 5 wrong actions and approved the other 3, and we approved the agent's only wrong one.
- **The analyst is slow or away.** A held action does nothing until someone decides, and meanwhile the attack goes on. The approval delay runs measure this. With approvals after up to 30 minutes every attack was still stopped before exfiltration, but with no analyst at all the agent's isolations were never approved and the attacker exfiltrated data in 7 of 10 runs. A wrong analyst does the same. In the analyst sessions we rejected the agent's correct isolations and account disables 9 times, and 2 of its 3 attacks exfiltrated data. The console lists held requests oldest first and shows the evidence and the effect of each action. Under the normal policy low-impact actions do not wait. In our analyst sessions we used `--hold-all` and paused the clock while we decided.
- **The action limit per incident.** At most 6 actions per incident keep a confused agent from locking out half the company. In one analyst session the spray had used up the incident's actions, so the gate refused the playbooks' C2 blocks and the isolation of the foothold, and the attacker exfiltrated data.
- **Invented evidence and invalid tool calls.** They are rejected and the agent has to fix them. We report the rate of invalid tool calls (under 1% for gpt-oss:20b on the 10 seeds after the tool fixes of 20 November, 18% before).

## 7. Implementation plan

**Already done (13-15 November):** the simulator, broker and ingestion, storage, features, the three detectors with the model registry, correlation, the router and playbooks, the policy gate, the MCP server and the agent, the evidence verifier, the drift monitor with M1 retraining, the rules baseline, the console with the live demo, and the evaluation scripts with the first results. CI runs 182 unit tests on every push.

**Plan until the final presentation (week 14):**

| Week | Dates | Work | Result |
| --- | --- | --- | --- |
| 8 | 16‑22 Nov | Milestone 2 document. Re-run all experiments after the determinism fix from 15 November | Updated evaluation report |
| 9 | 23‑29 Nov | Milestone 1 feedback. Fit the simulator on the real LANL and RBA data. Save retrained models in the registry | Fitted calibration, compared with the current one |
| 10 | 30 Nov‑6 Dec | Rebuild the data, retrain M1-M3 and re-run the evaluation with the new calibration | Results for both calibrations |
| 11 | 7‑13 Dec | gpt-oss:20b on all 10 seeds, with and without the verifier. Start a second attack campaign (different initial access, C2 and exfiltration) | LLM results with significance tests; the second campaign in the simulator |
| 12 | 14‑20 Dec | Test the system on the second campaign without changing the detectors. Compare Qwen3 with gpt-oss:20b | Generalisation and model comparison |
| Break | 21‑27 Dec | Ablations: no quoting, no verifier, no scoring tools. Analyst sessions in the live demo, two for each of us | Ablation results. Human review results |
| Break | 28 Dec‑3 Jan | DeepLog-style LSTM compared with M3 | DeepLog results |
| 13 | 4‑10 Jan | Final report, slides and a demo video | Report and slides |
| 14 | 11‑17 Jan | Final presentation | |

By the progress review on 31 December we expect to have finished everything up to the ablations and the analyst sessions, with DeepLog still in progress.

**Risks.**

- The LANL files are large (about 10 GB compressed). If needed we fit the calibration on a sample of days, and the current values stay as a fallback.
- One LLM run takes 12-25 minutes and the plan needs about 60 runs, so we will run them overnight.
- Qwen3-30B-A3B needs about 19 GB of memory, which may be too much on a laptop with 24 GB. In that case we use Qwen3-14B.
- The second campaign could turn out too easy or too hard. We will fix its design before measuring anything and report the results either way.
- Six analyst sessions give only a few dozen decisions, made by the people who built the system. We report them as a first look at human review, not as a statistical test.

## 8. Changes to this plan

We will write down here any significant change to this plan, with the reason.

**20 November (week 8).** We re-ran all the experiments with the current code. The detectors, the ten end-to-end seeds and S1 gave the same numbers as before, which also shows that the runs are repeatable, and the S2 load test gave almost the same. The Milestone 1 feedback asked for no changes. While re-running we also did some extra work that was not in the plan:

- The gpt-oss:20b runs showed why the agent was noisy. The model often wrote an account or host without its `user:` or `host:` prefix, and the timeline tool named the sign-in stream "sign-in", so every sign-in timeline it asked for came back empty. We fixed the tools and made the prompt clearer. On three seeds the failed tool calls went from 18% to 3.5%, but the agent still made false containments (4, against 2 before), so its judgement on what to contain is now the main weakness of the local model.
- We tried blocking a clear password spray before the agent's triage (`--fast-block`). It contained 3 minutes sooner with no false containment, so we keep it as an option and will decide later if it becomes the default.
- We tried giving M3 the nine window features its rows already have. It was not better on the validation week, so M3 stays as it is.

The plan for the next weeks does not change.

**17 December (week 12).** The Milestone 2 feedback asked us to expand the evaluation plan for human review: to state which actions need approval, and to report the runs with automatic approvals apart from any results that measure analyst decisions and response time. We changed the evaluation as follows:

- Section 6 now has a table of the actions and what the policy gate does with each of them, and the rules for the hourly limit, the limit per incident and protected servers.
- All our results so far come from runs with automatic approval. The report, the README and the console now say so next to each of them. Every run also records how many actions needed approval and whether one of them stopped the attack. In 7 of the agent's 10 end-to-end runs the attack was stopped by isolating a host, an action that waits for an analyst outside the evaluation.
- New approval delay runs, where a stand-in approves held actions after 5, 15 or 30 minutes, or never, with their own section in the report and a Human review tab in the console. Up to 30 minutes the delay changed little, but with no analyst the agent stopped only 3 of 10 attacks before exfiltration, while the playbooks still stopped all 10.
- New analyst sessions in the live demo (`soc demo --pause-for-approval`, scored by `soc evaluate review`). They are planned for 21-27 December, together with the ablations.

Nothing else in the plan changes.

**18 December (week 12).** We ran S2 again, and gpt-oss:20b on all 10 end-to-end seeds with and without the verifier, so that these runs also record their approvals. The plan had the ten LLM seeds in week 11. S2 gave almost the same numbers as before. In every LLM run the attack was stopped before exfiltration by an isolation that was approved automatically. The local model made 8 false containments in 5 of the 10 runs, against none by the scripted analyst. The paired test gave p = 0.0625, which is the lowest it can give when only 5 seeds differ. Only one of the 8 was an isolation, and the others were blocks and revokes. The verifier did not reduce them (7, p = 1.0), and with it the attacker reached lateral movement in 3 runs instead of 1 (p = 0.078 for the furthest stage). So the local model's judgement on what to contain is still its main weakness, and the verifier does not fix it.

**19 December (week 12).** The entries of 17 and 18 December said that the plan did not change, but they missed that most of the work of weeks 9 to 11 had slipped. Only the ten LLM seeds of week 11 were done, a week late. We did the rest now:

- *Week 9, calibration.* `soc calibrate` read only the first 5 million records of each file, which for LANL's logons is the first seven hours. It now spreads a sample over the whole file. We downloaded LANL and RBA and fitted `fitted.yaml`. Before using the fit we changed three things, because the first result did not describe benign users of a company. The users' activity and failure rate come from interactive logons, since user accounts also log on automatically all night. RBA's failure rate is not used and its attack addresses are left out, since it is a consumer service where half the logins fail in some months. LANL's flow durations are whole seconds, so each is spread over its second. The fit is far from our hand-set values: flatter days and weeks, smaller flows with a heavier tail, and 16% of interactive logons failing instead of 4%.
- *Week 9, registry.* An M1 retrained on drift is now saved in the registry as a version that is not promoted.
- *Week 10.* We rebuilt the datasets on the fitted calibration, retrained M1-M3 and ran the detectors and the ten end-to-end seeds again. The conclusions did not change: the agent stopped every attack with no false containment, against 37 and 36 for the baselines.
- *Week 11, second campaign.* It follows APT41's use of Google Command and Control: a phishing link, an implant that reads its commands from Google Sheets, ProcDump, WMI lateral movement and an rclone upload to Google Drive. Its C2 and upload go to Google, which the policy gate never blocks. We fixed its design before running it.
- *Week 12, generalisation.* With nothing changed for it, the scripted analyst stopped only 3 of 10 attacks of the second campaign. M3 saw the phishing chain within minutes, but its alert only had discovery techniques, so the incident was only logged. gpt-oss:20b stopped 9 of 10 and the baselines all 10, with 47 and 35 false containments.
- *Week 12, Qwen3.* Qwen3-30B-A3B needs about 19 GB and would not fit next to everything else in 24 GB, so we used Qwen3-14B, as planned for that case. One triage took about 7 minutes, more than twice the time limit, so most of its triages timed out and the playbooks decided. It stopped every attack but made 33 false containments, against 8 for gpt-oss:20b (p = 0.004).

We will not change the detectors, the risk scoring or the scripted analyst for the second campaign, so that it stays a test of generalisation. The plan for the break does not change: the ablations and the analyst sessions.

**19 December, the ablations.** The laptop was free, so we also ran the ablations planned for the break. The one without the verifier was already done on 18 December. `soc evaluate ablations` runs the agent without the quoting or without the scoring tools on the 10 end-to-end seeds:

- Without the quoting, gpt-oss:20b made 5 false containments, and without the scoring tools 2, against 8 for the complete agent. Neither difference is significant (p = 0.56 and p = 0.19), and every attack was still stopped.
- The attacker's note reached the model in only 2 attack incidents without the quoting, and it called 1 of them benign. With the quoting, in the runs without the scoring tools, it was 2 of 4. That is too few to show what the quoting adds. In one run where it called such an incident benign, the containment came 2.3 hours later than in the complete agent's run on the same seed. We did not keep the model's reasons, so we cannot tell if the note caused it.
- Without the scoring tools the model was faster (40 seconds per triage against 71) and made fewer false containments, so on these seeds the tools did not help it. The scripted analyst also did as well without them.
- While setting this up we found that a call with a single seed always ran in the week of seed 401. We had run gpt-oss:20b on the second campaign one seed at a time, so nine of its runs were in the wrong week. We fixed this and ran them again. gpt-oss:20b stopped all 10 attacks with 3 false containments, not 9 of 10 with 9 as we wrote above. No other results were affected.

The analyst sessions are still planned for 21-27 December, and DeepLog for 28 December to 3 January.

**19 December, the analyst sessions.** Adrian played two trial sessions in the live demo under the normal rules, one with the agent and one with the detectors and playbooks (seeds 601 and 602). Nothing waited for him in either. The agent and the playbooks blocked the spray addresses and revoked the stolen accounts' sessions before the attacker could use them, and those actions run at once. So the attack stalled at its first step and no host had to be isolated. Sessions like these would have nothing to score. In the analyst sessions every action now waits for the analyst (`soc demo --hold-all`), not only the high-impact ones. This also tests whether an analyst catches the wrong blocks and revokes, which are most of the false containments and never wait under the normal rules. The two trial sessions stay in the report. Each of us plays seeds he has not seen: Chris 601 and 602, Dragos 603 and 604, and Adrian 605 and 606, still in 21-27 December.

**19 December, the six analyst sessions.** We played the six sessions the same evening, earlier than planned. In 57 decisions we were right 44 times. We approved almost every block and revoke, including 3 of the 5 the playbooks took against innocent users and addresses. All 9 wrong rejections were the agent's isolations of the file server or the foothold and its disables of the stolen admin account, and in two of the three agent sessions the attacker exfiltrated data. In one playbooks session data left although we decided correctly, because the incident had used its 6 actions and the gate refused the rest. While scoring the sessions we found that an action the agent asked for again after a rejection was counted only once. Each request now counts as a decision. The plan for the next weeks does not change: DeepLog from 28 December, then the report.

**20 December, DeepLog.** The laptop was free, so we did the DeepLog comparison now instead of from 28 December. The LSTM learns from the same benign week as M3 which process launch usually comes next on a host, and `soc evaluate deeplog` scores the same 10-minute windows. We trained it with three seeds. When a window is scored like in M3, by how surprising its launches are, the LSTM ranked the attack windows a little better than M3 on the test weeks (PR-AUC 0.77 to 0.89, against 0.75), and with seed 0 it alerted just as early. But it raised 6 to 11 false alarms a day, against 4.5 for M3. The paper's own rule flags a launch that is not among the LSTM's g likeliest guesses. It did worse, because normal launches are hard to predict: the LSTM's first guess was right only 29% of the time. Giving the LSTM the host's peer group, which M3 uses, helped a little. The validation week has only 9 attack windows, so these differences are small. We keep M3, because it makes fewer false alarms, its alerts name the rare launches, and it needs no training. Torch is in an optional dependency group, so the normal install and CI do not need it. The plan for January does not change: the final report, the slides and the demo video, then the presentation.

**20 December, the fast block.** On 20 November we left open whether blocking a clear password spray before the agent's triage (`--fast-block`) should become the default. We keep it as an option, off by default. It contained the attack 3 minutes sooner, but every attack was also stopped before exfiltration without it. The block also runs before anyone has looked at the incident, and we tried it only with the scripted analyst against the first campaign's spray, not with gpt-oss:20b.
