"use client";

import { IconArrowRight, IconCheck, IconChevronRight, IconMessageReport, IconThumbDown, IconThumbUp, IconUserCircle, IconX } from "@tabler/icons-react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { AnimatePresence, motion } from "framer-motion";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/states";
import { api, DATA_MODE } from "@/lib/api";
import { waitingQueue } from "@/lib/approvals";
import { fmtTime, titleCase } from "@/lib/format";
import { keys, useActions, useHealth } from "@/lib/queries";
import type { Action, Feedback } from "@/lib/types";
import { actionHref, cn } from "@/lib/utils";

import { ACTION_META, ActionStatusBadge } from "../soc/badges";

export const ANALYST = "soc-analyst";

function useRefresh() {
  const client = useQueryClient();
  return () => {
    ["incident", "incidents", "entity", "metrics", "trace", "audit", "health"].forEach((key) => client.invalidateQueries({ queryKey: [key] }));
    return client.invalidateQueries({ queryKey: ["actions"] });
  };
}

/** Approve and reject for an action that waits for the analyst, with the reason for a rejection. */
function useDecision(action: Action) {
  const refresh = useRefresh();
  const [rejecting, setRejecting] = useState(false);
  const [reason, setReason] = useState("");
  const approve = useMutation({
    mutationFn: () => api.approve(action.action_id, ANALYST),
    onSuccess: (a) => {
      if (a.status === "failed") {
        toast.error(`Execution failed for ${a.target}`);
        return;
      }
      toast.success(`${ACTION_META[a.type]?.label ?? a.type} ${a.target} approved`, { description: `status: ${a.status}` });
    },
    onSettled: refresh,
    onError: (e) => toast.error("Approval failed", { description: e instanceof Error ? e.message : String(e) }),
  });
  const reject = useMutation({
    mutationFn: () => api.reject(action.action_id, ANALYST, reason),
    onSuccess: (a) => {
      toast(`${ACTION_META[a.type]?.label ?? a.type} ${a.target} rejected`);
      setRejecting(false);
      setReason("");
    },
    onSettled: refresh,
    onError: (e) => toast.error("Rejection failed", { description: e instanceof Error ? e.message : String(e) }),
  });
  return { approve, reject, rejecting, setRejecting, reason, setReason };
}

type Decision = ReturnType<typeof useDecision>;

function DecisionButtons({ decision, onNext }: { decision: Decision; onNext?: () => void }) {
  const busy = decision.approve.isPending || decision.reject.isPending;
  return (
    <div className="flex flex-wrap gap-2">
      <Button size="sm" variant="ok" icon={<IconCheck size={13} />} disabled={busy || decision.rejecting} loading={decision.approve.isPending} onClick={() => decision.approve.mutate()}>
        Approve
      </Button>
      {onNext && (
        <Button size="sm" variant="secondary" disabled={busy || decision.rejecting} onClick={onNext}>
          Approve &amp; next <IconArrowRight size={13} />
        </Button>
      )}
      <Button size="sm" variant="danger" disabled={busy} aria-expanded={decision.rejecting} icon={<IconX size={13} />} onClick={() => decision.setRejecting(!decision.rejecting)}>
        {decision.rejecting ? "Cancel" : "Reject"}
      </Button>
    </div>
  );
}

function RejectReason({ decision }: { decision: Decision }) {
  return (
    <AnimatePresence>
      {decision.rejecting ? (
        <motion.div initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={{ height: 0, opacity: 0 }} className="overflow-hidden">
          <div className="mt-2 flex gap-2 p-0.5">
            <input
              autoFocus
              aria-label="Reason for rejection"
              maxLength={500}
              value={decision.reason}
              onChange={(e) => decision.setReason(e.target.value)}
              placeholder="Reason (optional)"
              className="h-8 min-w-0 flex-1 rounded-lg bg-raised px-3 text-xs text-ink outline-none ring-1 ring-line focus:ring-danger/60"
            />
            <Button size="sm" variant="danger" loading={decision.reject.isPending} onClick={() => decision.reject.mutate()}>
              Confirm
            </Button>
          </div>
        </motion.div>
      ) : null}
    </AnimatePresence>
  );
}

export function ActionDecision({ action, inline = false }: { action: Action; inline?: boolean }) {
  const decision = useDecision(action);
  const { data: health } = useHealth();
  const { data: waiting } = useActions(["pending_approval"]);
  const client = useQueryClient();
  const router = useRouter();
  if (action.status !== "pending_approval" || DATA_MODE === "static" || !health?.live) return null;

  // The API can reject a stale approval. Only advance after success and the queue refresh.
  function approveNext() {
    decision.approve.mutate(undefined, {
      onSuccess: (result) => {
        if (result.status !== "executed") return;
        const queue = client.getQueryState<Action[]>(keys.actions(["pending_approval"]));
        if (queue?.status !== "success" || queue.isInvalidated || queue.fetchStatus !== "idle") {
          toast.error("Could not refresh the approval queue");
          return;
        }
        const [next] = waitingQueue(queue.data ?? [], action.action_id);
        if (next) router.push(actionHref(next.action_id));
        else toast("No other actions are waiting");
      },
    });
  }
  const hasNext = !inline && waitingQueue(waiting ?? [], action.action_id).length > 0;
  return (
    <div className={inline ? "min-w-0 max-w-full" : "border-t border-line pt-4"}>
      <DecisionButtons decision={decision} onNext={hasNext ? approveNext : undefined} />
      <RejectReason decision={decision} />
    </div>
  );
}

export function ActionRow({ action, compact = false }: { action: Action; compact?: boolean }) {
  const pending = action.status === "pending_approval";
  return (
    <motion.li
      layout
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      className={cn("group @container px-4 py-3 transition-colors hover:bg-raised/40", pending && "bg-warn/[0.05]")}
    >
      <div className="flex flex-col gap-2 @2xl:flex-row @2xl:items-center">
        <Link href={actionHref(action.action_id)} className="flex min-w-0 flex-1 items-start gap-3">
          <span
            className={cn(
              "grid size-8 shrink-0 place-items-center rounded-lg ring-1",
              action.impact === "high" ? "bg-danger/10 text-danger ring-danger/30" : "bg-ok/10 text-ok ring-ok/30",
            )}
          >
            {ACTION_META[action.type]?.icon}
          </span>
          <div className="min-w-0 flex-1">
            <div className="flex flex-col gap-1.5 @lg:flex-row @lg:flex-wrap @lg:items-center">
              <div className="flex flex-wrap items-baseline gap-x-1.5">
                <span className="text-sm font-medium text-ink group-hover:text-brand">{ACTION_META[action.type]?.label ?? action.type}</span>
                <span className="break-all font-mono text-sm text-brand">{action.target}</span>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <ActionStatusBadge status={action.status} />
                <Badge tone={action.impact === "high" ? "danger" : "neutral"}>{action.impact} impact</Badge>
              </div>
            </div>
            <div className="mt-1 flex flex-wrap gap-x-2 gap-y-0.5 text-xs text-faint">
              <span>{compact ? titleCase(action.requested_by) : `Requested by ${action.requested_by}`} · {fmtTime(action.created_at)}</span>
              {!compact && action.approved_by && <span>{action.status === "rejected" ? "Rejected" : "Approved"} by {action.approved_by}</span>}
              {!compact && action.executed_at && <span>Executed {fmtTime(action.executed_at, "HH:mm")}</span>}
              <span className="font-mono text-[11px]">{action.action_id}</span>
              {!compact && action.incident_id && <span className="font-mono text-[11px]">{action.incident_id}</span>}
            </div>
            {!compact && action.justification && <p className="mt-1.5 line-clamp-2 text-xs leading-relaxed text-dim">{action.justification}</p>}
          </div>
          <IconChevronRight size={16} className="shrink-0 self-center text-faint transition-transform group-hover:translate-x-0.5 group-hover:text-ink" />
        </Link>
        {pending && <ActionDecision key={action.created_at} action={action} inline />}
      </div>
    </motion.li>
  );
}

export function ActionsPanel({ actions }: { actions: Action[] }) {
  if (!actions.length)
    return <EmptyState title="No containment for this incident">The agent or a playbook proposes actions when it decides.</EmptyState>;
  const order = { pending_approval: 0, executed: 1, approved: 2, proposed: 3, denied: 4, rejected: 5, failed: 6 } as const;
  return (
    <ul className="divide-y divide-line/60">
      {[...actions]
        .sort((a, b) => (order[a.status] ?? 9) - (order[b.status] ?? 9))
        .map((action) => (
          <ActionRow key={action.action_id} action={action} compact />
        ))}
    </ul>
  );
}

const VERDICTS = [
  { value: "true_positive", label: "True positive", icon: <IconThumbUp size={14} />, variant: "danger" as const },
  { value: "false_positive", label: "False positive", icon: <IconThumbDown size={14} />, variant: "ok" as const },
  { value: "benign_positive", label: "Benign positive", icon: <IconMessageReport size={14} />, variant: "secondary" as const },
];

export function FeedbackPanel({ incidentId, feedback }: { incidentId: string; feedback: Feedback[] }) {
  const refresh = useRefresh();
  const [comment, setComment] = useState("");
  const send = useMutation({
    mutationFn: (verdict: string) => api.feedback(incidentId, { analyst: ANALYST, verdict, comment }),
    onSuccess: (r) => {
      toast.success(`Labelled ${r.alerts} alerts as ${titleCase(r.verdict)}`, { description: "Feeds per-detector FP statistics and retraining." });
      setComment("");
      refresh();
    },
    onError: (e) => toast.error("Feedback failed", { description: e instanceof Error ? e.message : String(e) }),
  });
  const latest = new Map<string, Feedback>();
  feedback.forEach((f) => latest.set(f.alert_id, f));
  const tally: Record<string, number> = {};
  latest.forEach((f) => (tally[f.verdict] = (tally[f.verdict] ?? 0) + 1));
  return (
    <div className="space-y-3 px-4 py-4">
      <p className="text-xs text-dim">
        Your verdict labels every alert of the incident. Labels drive the detectors&apos; false-positive statistics and become training
        labels for retraining.
      </p>
      <textarea
        value={comment}
        onChange={(e) => setComment(e.target.value)}
        rows={2}
        placeholder="Optional comment (e.g. confirmed business travel with the employee)"
        disabled={DATA_MODE === "static"}
        className="w-full resize-none rounded-lg bg-raised px-3 py-2 text-xs text-ink outline-none ring-1 ring-line placeholder:text-faint focus:ring-brand/60 disabled:opacity-50"
      />
      <div className="flex flex-wrap gap-2">
        {VERDICTS.map((v) => (
          <Button
            key={v.value}
            size="sm"
            variant={v.variant}
            icon={v.icon}
            loading={send.isPending && send.variables === v.value}
            disabled={DATA_MODE === "static"}
            onClick={() => send.mutate(v.value)}
          >
            {v.label}
          </Button>
        ))}
      </div>
      {latest.size ? (
        <div className="flex flex-wrap items-center gap-2 text-xs text-faint">
          <IconUserCircle size={14} />
          {Object.entries(tally).map(([verdict, n]) => (
            <Badge key={verdict} tone={verdict === "true_positive" ? "danger" : verdict === "false_positive" ? "ok" : "neutral"}>
              {titleCase(verdict)} · {n} alerts
            </Badge>
          ))}
        </div>
      ) : null}
    </div>
  );
}
