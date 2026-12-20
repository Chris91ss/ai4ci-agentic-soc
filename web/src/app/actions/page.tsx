"use client";

import { IconBolt, IconHourglass, IconSearch } from "@tabler/icons-react";
import { Suspense, useMemo, useState } from "react";

import { ActionRow } from "@/components/incident/response";
import { ACTION_META } from "@/components/soc/badges";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/states";
import { Segmented } from "@/components/ui/tabs";
import { useActions, useHealth } from "@/lib/queries";
import type { Action } from "@/lib/types";
import { useQueryParam } from "@/lib/url";

const VIEWS = {
  pending: ["pending_approval"],
  executed: ["executed"],
  refused: ["denied", "rejected", "failed"],
  all: undefined,
} as const;
const VIEW_KEYS = Object.keys(VIEWS) as (keyof typeof VIEWS)[];
const REQUESTERS = ["all", "agent", "playbook", "analyst"] as const;

function matches(action: Action, text: string) {
  if (!text) return true;
  const haystack = `${action.action_id} ${action.type} ${action.target} ${action.incident_id ?? ""} ${action.justification}`.toLowerCase();
  return text
    .toLowerCase()
    .split(/\s+/)
    .every((word) => haystack.includes(word));
}

export default function ActionsPage() {
  return (
    <Suspense fallback={<Skeleton className="h-96 w-full" />}>
      <Actions />
    </Suspense>
  );
}

function Actions() {
  const [view, setView] = useQueryParam("view", "all", VIEW_KEYS);
  const [by, setBy] = useQueryParam("by", "all", REQUESTERS);
  const [text, setText] = useState("");
  const { data: health } = useHealth();
  const { data, error, isLoading } = useActions();
  const counts = useMemo(() => {
    const out: Record<string, number> = {};
    for (const a of data ?? []) out[a.status] = (out[a.status] ?? 0) + 1;
    return out;
  }, [data]);
  const statuses = VIEWS[view] as readonly string[] | undefined;
  const shown = (data ?? []).filter(
    (a) => (!statuses || statuses.includes(a.status)) && (by === "all" || a.requested_by === by) && matches(a, text),
  );
  const byType = useMemo(() => {
    const out: Record<string, number> = {};
    for (const a of data ?? []) if (a.status === "executed") out[a.type] = (out[a.type] ?? 0) + 1;
    return out;
  }, [data]);

  return (
    <>
      <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-gradient text-2xl font-semibold tracking-tight">Containment actions</h1>
          <p className="mt-1 text-sm text-dim">
            Select a request to review its evidence, impact and history.
            {health?.live === false ? " Recorded run · read-only." : health?.run?.hold_all ? " Every allowed action waits for an analyst." : ""}
          </p>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {Object.entries(byType).map(([type, n]) => (
            <Badge key={type} tone="ok" icon={ACTION_META[type as keyof typeof ACTION_META]?.icon}>
              {ACTION_META[type as keyof typeof ACTION_META]?.label ?? type} · {n}
            </Badge>
          ))}
        </div>
      </div>
      <Card>
        <div className="flex flex-wrap items-center gap-3 border-b border-line px-5 py-3">
          <Segmented
            id="action-view"
            value={view}
            onChange={setView}
            options={[
              { value: "all", label: `All ${data?.length ?? 0}` },
              {
                value: "pending",
                label: (
                  <span className="inline-flex items-center gap-1">
                    <IconHourglass size={12} />
                    Awaiting approval {counts.pending_approval ?? 0}
                  </span>
                ),
              },
              { value: "executed", label: `Executed ${counts.executed ?? 0}` },
              { value: "refused", label: `Denied / rejected ${(counts.denied ?? 0) + (counts.rejected ?? 0) + (counts.failed ?? 0)}` },
            ]}
          />
          <Segmented
            id="action-by"
            value={by}
            onChange={setBy}
            options={[
              { value: "all", label: "Anyone" },
              { value: "agent", label: "Agent" },
              { value: "playbook", label: "Playbooks" },
              { value: "analyst", label: "Analyst" },
            ]}
          />
          <label className="relative ml-auto flex min-w-56 flex-1 items-center sm:max-w-xs">
            <IconSearch size={14} className="pointer-events-none absolute left-2.5 text-faint" />
            <input
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder="Target, action, incident…"
              aria-label="Filter the actions"
              className="h-8 w-full rounded-lg bg-raised pl-8 pr-3 text-xs text-ink outline-none ring-1 ring-line placeholder:text-faint focus:ring-brand/60"
            />
          </label>
          <span className="text-xs tabular-nums text-faint">{shown.length} shown</span>
        </div>
        {error ? (
          <ErrorState error={error} />
        ) : isLoading ? (
          <div className="space-y-2 p-5">
            {Array.from({ length: 5 }, (_, i) => (
              <Skeleton key={i} className="h-16 w-full" />
            ))}
          </div>
        ) : shown.length ? (
          <ul className="divide-y divide-line/60">
            {shown.map((action) => (
              <ActionRow key={action.action_id} action={action} />
            ))}
          </ul>
        ) : (
          <EmptyState icon={<IconBolt size={20} />} title="No actions here" />
        )}
      </Card>
    </>
  );
}
