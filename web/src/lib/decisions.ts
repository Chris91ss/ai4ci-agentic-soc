import type { DecisionRecord, ToolCall } from "./types";

type Review = { decision: DecisionRecord; calls: ToolCall[] };

// Repeated triages can cite new evidence for the same judgement. Keep each trace intact.
function judgement({ decided_by, incident_id, model, verdict, confidence, decision }: DecisionRecord) {
  return JSON.stringify([
    incident_id, decided_by, model, verdict, confidence, decision.original_verdict, decision.injection_seen,
    decision.note, decision.rationale, decision.action, decision.extra_actions,
  ]);
}

export function groupDecisions(reviews: Review[]) {
  const groups: Review[][] = [];
  let previous: string | undefined;
  for (const review of reviews) {
    const key = judgement(review.decision);
    if (key !== previous) groups.push([]);
    groups[groups.length - 1].push(review);
    previous = key;
  }
  return groups;
}
