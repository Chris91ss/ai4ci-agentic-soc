import assert from "node:assert/strict";
import test from "node:test";

import { activityBins, groupActivity } from "../src/lib/activity.ts";
import { supportingAlerts, waitingQueue } from "../src/lib/approvals.ts";
import { groupDecisions } from "../src/lib/decisions.ts";

const start = Date.parse("2026-03-09T09:00:00Z");
const time = (minute) => new Date(start + minute * 60_000).toISOString();

test("the next request is the oldest still waiting, never the one just approved", () => {
  const request = (id, minute, status = "pending_approval") => ({ action_id: id, created_at: time(minute), status });
  const rows = [request("current", 1), request("third", 5), request("second", 2), request("done", 0, "executed")];
  assert.deepEqual(waitingQueue(rows, "current").map((a) => a.action_id), ["second", "third"]);
  assert.deepEqual(waitingQueue([rows[0]], "current"), []);
});

test("an action highlights distinct, relevant alerts, not later evidence from a merged incident", () => {
  const action = { type: "isolate_host", target: "WS-1", created_at: time(5), evidence_ids: ["cited", "other"] };
  const alert = (id, score, host, minute = 1, summary = id) => ({
    alert_id: id, summary, score, created_at: time(minute), entities: { hosts: [host] },
  });
  const alerts = [
    alert("related", 0.9, "WS-1"), alert("other", 0.99, "WS-2"), alert("future", 1, "WS-1", 6),
    alert("unrelated", 1, "WS-2"), alert("duplicate", 0.8, "WS-1", 1, "related"), alert("cited", 0.7, "WS-1"),
  ];
  assert.deepEqual(supportingAlerts(action, alerts).map(({ alert, cited }) => [alert.alert_id, cited]), [
    ["cited", true], ["related", false], ["other", true],
  ]);
});

test("repeated judgements retain their own evidence and calls; a different target breaks the group", () => {
  const review = (id, target) => ({
    decision: { id, verdict: "malicious", decision: { rationale: "corroborated", action: { type: "isolate_host", target }, evidence: [{ id }] } },
    calls: [{ id }],
  });
  const reviews = [review(4, "A"), review(3, "A"), review(2, "B"), review(1, "A")];
  const groups = groupDecisions(reviews);
  assert.deepEqual(groups.map((g) => g.length), [2, 1, 1]);
  assert.deepEqual(groups.flat(), reviews);
});

test("small consecutive heartbeats fold but a large transfer or changed outcome stays visible", () => {
  const flow = (minute, bytes) => ({
    stream: "flow", event_id: String(minute), event_time: time(minute), src_port: 10000 + minute,
    dst_ip: "10.0.0.1", dst_port: 8443, service: "edr", bytes_out: bytes,
  });
  const signIn = { stream: "signin", user_id: "ana", event_time: time(60) };
  const events = [
    { ...signIn, outcome: "success" }, { ...signIn, outcome: "failure" },
    flow(45, 900), flow(30, 8000), flow(15, 1200), flow(0, 950),
  ];
  const groups = groupActivity(events);
  assert.deepEqual(groups.map((g) => g.length), [1, 1, 1, 1, 2]);
  assert.deepEqual(groups.flat(), events);
  const bins = activityBins(events, start, Date.parse(time(24 * 60)));
  assert.equal(bins[0].counts.flow, 4);
  assert.equal(bins[1].counts.signin, 2);
  assert.equal(bins.flatMap((b) => b.events).length, events.length);
});
