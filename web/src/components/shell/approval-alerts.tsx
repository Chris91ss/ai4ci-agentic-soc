"use client";

import { IconArrowRight, IconChevronDown, IconHourglass } from "@tabler/icons-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { Popover } from "radix-ui";
import { useEffect, useRef, useState } from "react";
import { toast } from "sonner";

import { ACTION_META } from "@/components/soc/badges";
import { Badge } from "@/components/ui/badge";
import { actionImpact, supportingAlerts, targetEntity, waitingQueue } from "@/lib/approvals";
import { fmtTime } from "@/lib/format";
import { useActions, useEntity, useIncident } from "@/lib/queries";
import type { Action } from "@/lib/types";
import { actionHref, cn } from "@/lib/utils";

function Preview({ action }: { action: Action }) {
  const [expanded, setExpanded] = useState(false);
  const incident = useIncident(action.incident_id);
  const asset = useEntity(action.type === "isolate_host" ? targetEntity(action) : null);
  const impact = actionImpact(action.type, asset.data?.host);
  const signals = supportingAlerts(action, incident.data?.alerts ?? []).slice(0, 2);
  return (
    <span className="mt-1 block space-y-1 text-xs leading-snug text-dim">
      <span className="block text-faint">{action.incident_id ?? action.action_id} · {action.requested_by} · {action.impact} impact</span>
      {signals.length ? signals.map(({ alert, cited }, index) => (
        <span key={alert.alert_id} className={index && !expanded ? "hidden md:line-clamp-2" : "line-clamp-2"} title={alert.summary}>
          <strong className="text-ink">{cited ? "Cited" : "Related"} {alert.detector}:</strong> {alert.summary}
        </span>
      )) : (
        <span className="line-clamp-2">{action.justification || "Review the request for supporting evidence."}</span>
      )}
      <button type="button" aria-expanded={expanded} onClick={() => setExpanded(!expanded)} className="block text-brand md:hidden">
        {expanded ? "Show less" : "Show impact"}
      </button>
      <span className={cn("space-y-1", expanded ? "block" : "hidden md:block")}>
        <span className="block"><strong className="text-ink">Approve:</strong> {impact.approve}</span>
        <span className="block"><strong className="text-ink">Reject:</strong> {impact.reject}</span>
      </span>
    </span>
  );
}

/** An action can be proposed again under the same ID after a rejection. */
function requestKey(action: Action) {
  return `${action.action_id}:${action.created_at}`;
}

export function ApprovalInbox({ paused }: { paused: boolean }) {
  const router = useRouter();
  const reviewing = usePathname().replace(/\/$/, "") === "/action";
  const { data: pending, error, isLoading } = useActions(["pending_approval"]);
  const queue = waitingQueue(pending ?? []);
  const shown = useRef(new Set<string>());

  useEffect(() => {
    const ids = shown.current;
    return () => {
      ids.forEach((id) => toast.dismiss(id));
      ids.clear();
    };
  }, []);

  useEffect(() => {
    if (!pending) return;
    // The detail page already shows the evidence and controls. A persistent toast there
    // can cover the reject form, so leave the rest of the queue in the top bar.
    const waiting = new Set(reviewing ? [] : pending.map(requestKey));
    shown.current.forEach((id) => {
      if (!waiting.has(id)) {
        toast.dismiss(id);
        shown.current.delete(id);
      }
    });
    if (reviewing) return;
    pending.forEach((action) => {
      const id = requestKey(action);
      if (shown.current.has(id)) return;
      shown.current.add(id);
      toast(`${ACTION_META[action.type]?.label ?? action.type} ${action.target} needs approval`, {
        id,
        icon: <IconHourglass size={16} className="text-warn" />,
        description: <Preview action={action} />,
        duration: Infinity,
        closeButton: true,
        position: "bottom-left",
        action: { label: "Review", onClick: () => router.push(actionHref(action.action_id)) },
        actionButtonStyle: { background: "#22d3ee", color: "#090c12", fontWeight: 600 },
      });
    });
  }, [pending, reviewing, router]);

  const count = error ? "?" : isLoading ? "…" : queue.length;
  return (
    <Popover.Root>
      <Popover.Trigger asChild>
        <button
          className={cn(
            "inline-flex h-8 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-2.5 text-xs font-medium ring-1",
            queue.length || paused ? "bg-warn/10 text-warn ring-warn/40 hover:bg-warn/20" : "bg-raised text-dim ring-line hover:text-ink",
          )}
          title="Pending approvals"
          aria-label={`Pending approvals: ${count}${paused ? ", clock paused" : ""}`}
        >
          <IconHourglass size={14} />
          <span className="hidden xl:inline">Approvals</span>
          <span className="font-mono tabular-nums" aria-live="polite">{count}</span>
          {paused && <span className="hidden sm:inline">· Clock paused</span>}
          {paused && <span className="hidden min-[360px]:inline sm:hidden">Paused</span>}
          <IconChevronDown size={13} className="hidden min-[390px]:block" />
        </button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content
          align="end"
          sideOffset={10}
          collisionPadding={12}
          aria-label="Pending approvals"
          className="z-50 w-[min(24rem,calc(100vw-24px))] overflow-hidden rounded-xl border border-line-strong bg-panel shadow-2xl"
        >
          <div className="flex items-center justify-between border-b border-line px-4 py-3">
            <h2 className="text-sm font-semibold">Pending approvals</h2>
            <span className="text-xs text-faint">Oldest first</span>
          </div>
          {error || isLoading || !queue.length ? (
            <p className="p-4 text-sm text-dim">{error ? "Could not refresh approvals." : isLoading ? "Loading…" : "Nothing waiting for review."}</p>
          ) : (
            <ul className="max-h-[50dvh] divide-y divide-line overflow-y-auto">
              {queue.map((action) => (
                <li key={action.action_id}>
                  <Popover.Close asChild>
                    <Link href={actionHref(action.action_id)} className="block px-4 py-3 hover:bg-raised focus-visible:bg-raised">
                      <span className="flex items-center gap-2 text-sm font-medium">
                        {ACTION_META[action.type].icon} {ACTION_META[action.type].label}
                        <span className="truncate font-mono text-xs text-brand">{action.target}</span>
                        <Badge className="ml-auto" tone={action.impact === "high" ? "danger" : "neutral"}>{action.impact} impact</Badge>
                      </span>
                      <span className="mt-1 block text-xs text-faint">
                        {action.incident_id ?? action.action_id} · {action.requested_by} · {fmtTime(action.created_at)} UTC
                      </span>
                    </Link>
                  </Popover.Close>
                </li>
              ))}
            </ul>
          )}
          <Popover.Close asChild>
            <Link href="/actions?view=pending" className="flex items-center justify-between border-t border-line px-4 py-3 text-xs text-brand hover:bg-raised">
              View pending actions <IconArrowRight size={14} />
            </Link>
          </Popover.Close>
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}
