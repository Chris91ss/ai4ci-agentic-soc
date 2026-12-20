"use client";

import {
  IconAlertTriangle,
  IconArrowLeft,
  IconArrowRight,
  IconArrowUpRight,
  IconBan,
  IconChecks,
  IconCircleCheck,
  IconFileSearch,
  IconGavel,
  IconHandStop,
  IconMessage2,
  IconSend,
  IconShieldBolt,
  IconStack2,
  IconX,
} from "@tabler/icons-react";
import { motion } from "framer-motion";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import type { ReactNode } from "react";

import { evidenceSummary } from "@/components/incident/evidence";
import { ActionDecision, ActionRow } from "@/components/incident/response";
import { ACTION_META, ActionStatusBadge, DetectorBadge, PriorityBadge, StatusBadge, VerdictBadge } from "@/components/soc/badges";
import { EntityChip, KillChain } from "@/components/soc/entities";
import { RiskBar } from "@/components/soc/risk";
import { Badge, type Tone } from "@/components/ui/badge";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/states";
import { actionImpact, supportingAlerts, targetEntity } from "@/lib/approvals";
import { fmtDateTime, fmtTime } from "@/lib/format";
import { useActions, useAudit, useEntity, useEvidence, useIncident } from "@/lib/queries";
import type { Action, AuditEntry } from "@/lib/types";
import { alertHref, cn, evidenceHref, incidentHref } from "@/lib/utils";

const TONE_CLASS: Partial<Record<Tone, string>> = {
  brand: "bg-brand/10 text-brand ring-brand/30",
  warn: "bg-warn/10 text-warn ring-warn/30",
  danger: "bg-danger/10 text-danger ring-danger/30",
  ok: "bg-ok/10 text-ok ring-ok/30",
  info: "bg-info/10 text-info ring-info/30",
};

function who(actor: string) {
  if (actor.startsWith("analyst:")) return actor.slice("analyst:".length);
  return { agent: "the agent", playbook: "a playbook", analyst: "an analyst", "policy-gate": "the policy gate", executor: "the executor" }[actor] ?? actor;
}

/** One entry of the action's audit trail, in words. */
function describe(entry: AuditEntry): { icon: ReactNode; tone: Tone; title: string; detail?: string } {
  const d = entry.details as Record<string, unknown>;
  const reason = typeof d.reason === "string" && d.reason ? d.reason : undefined;
  switch (entry.action) {
    case "propose":
      return { icon: <IconSend size={14} />, tone: "brand", title: `Requested by ${who(entry.actor)}`, detail: typeof d.policy === "string" ? `Policy gate: ${d.policy}` : undefined };
    case "hold_for_approval":
      return { icon: <IconHandStop size={14} />, tone: "warn", title: "Held for an analyst", detail: reason };
    case "deny":
      return { icon: <IconBan size={14} />, tone: "danger", title: "Refused by the policy gate", detail: reason };
    case "approve":
      return { icon: <IconChecks size={14} />, tone: "ok", title: `Approved by ${who(entry.actor)}` };
    case "reject":
      return { icon: <IconX size={14} />, tone: "danger", title: `Rejected by ${who(entry.actor)}`, detail: reason ?? "No reason given" };
    case "executed":
      return { icon: <IconCircleCheck size={14} />, tone: "ok", title: "Executed" };
    case "failed":
      return { icon: <IconAlertTriangle size={14} />, tone: "danger", title: "Execution failed" };
    default:
      return { icon: <IconGavel size={14} />, tone: "info", title: `${entry.action} by ${who(entry.actor)}`, detail: reason };
  }
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <div className="text-[11px] uppercase tracking-wider text-faint">{label}</div>
      <div className="mt-1 break-words text-sm text-ink">{children}</div>
    </div>
  );
}

function History({ action }: { action: Action }) {
  const { data, error, isLoading } = useAudit(action.action_id);
  const entries = [...(data ?? [])].sort((a, b) => a.seq - b.seq);
  return (
    <Card>
      <CardHeader icon={<IconGavel size={16} />} title="What happened" subtitle="From the audit log: the request, the policy gate, the analyst and the executor" />
      {error ? (
        <ErrorState error={error} />
      ) : isLoading ? (
        <div className="space-y-2 p-5">
          {Array.from({ length: 3 }, (_, i) => (
            <Skeleton key={i} className="h-10 w-full" />
          ))}
        </div>
      ) : entries.length ? (
        <ol className="relative space-y-4 px-5 py-5 before:absolute before:bottom-7 before:left-[35px] before:top-7 before:w-px before:bg-line">
          {entries.map((entry, i) => {
            const step = describe(entry);
            return (
              <motion.li
                key={entry.seq}
                initial={{ opacity: 0, x: -6 }}
                animate={{ opacity: 1, x: 0 }}
                transition={{ delay: i * 0.05 }}
                className="relative flex gap-3"
              >
                <span className={cn("z-10 grid size-8 shrink-0 place-items-center rounded-full ring-1", TONE_CLASS[step.tone] ?? TONE_CLASS.info)}>{step.icon}</span>
                <div className="min-w-0 pt-1">
                  <div className="flex flex-wrap items-baseline gap-x-2">
                    <span className="text-sm text-ink">{step.title}</span>
                    <span className="font-mono text-[11px] text-faint">{fmtTime(entry.ts, "EEE d MMM HH:mm:ss")}</span>
                  </div>
                  {step.detail ? <p className="mt-0.5 text-xs text-dim">{step.detail}</p> : null}
                </div>
              </motion.li>
            );
          })}
        </ol>
      ) : (
        <EmptyState title="No audit entries">This run did not keep the action&apos;s audit trail.</EmptyState>
      )}
    </Card>
  );
}

function IncidentCard({ incidentId }: { incidentId: string }) {
  const { data, error } = useIncident(incidentId);
  const incident = data?.incident;
  return (
    <Card>
      <CardHeader
        icon={<IconStack2 size={16} />}
        title="Incident"
        subtitle={incident && incident.incident_id !== incidentId ? `Includes merged incident ${incidentId}` : "The incident the action was requested for"}
        action={
          <Link href={incidentHref(incident?.incident_id ?? incidentId)} className="inline-flex items-center gap-1 text-xs text-brand hover:underline">
            Open <IconArrowRight size={13} />
          </Link>
        }
      />
      <CardBody>
        {error ? (
          <ErrorState error={error} />
        ) : !incident ? (
          <Skeleton className="h-24 w-full" />
        ) : (
          <Link href={incidentHref(incident.incident_id)} className="block space-y-2.5 rounded-lg transition-colors">
            <div className="flex flex-wrap items-center gap-1.5">
              <PriorityBadge priority={incident.priority} />
              <span className="font-mono text-sm text-brand">{incident.incident_id}</span>
              <StatusBadge status={incident.status} />
              <VerdictBadge verdict={incident.verdict} />
            </div>
            <p className="line-clamp-3 text-xs leading-relaxed text-dim">{incident.summary.split(" | ")[0]}</p>
            <div className="flex flex-wrap items-center gap-1">
              {incident.detectors.map((d) => (
                <DetectorBadge key={d} detector={d} />
              ))}
            </div>
            <div className="flex items-center gap-3">
              <div className="flex-1">
                <KillChain techniques={incident.techniques} />
              </div>
              <RiskBar risk={incident.risk} />
            </div>
          </Link>
        )}
      </CardBody>
    </Card>
  );
}

function SupportingEvidence({ action, incidentId }: { action: Action; incidentId: string }) {
  const incident = useIncident(incidentId);
  const evidence = useEvidence(incidentId);
  const currentId = incident.data?.incident.incident_id ?? incidentId;
  const alerts = supportingAlerts(action, incident.data?.alerts ?? []);
  const items = new Map(evidence.data?.map((item) => [item.ref_id, item]));
  const signals = alerts.map(({ alert, cited, direct }) => ({
    id: alert.alert_id,
    href: items.has(alert.alert_id) ? evidenceHref(currentId, alert.alert_id) : alertHref(currentId, alert.alert_id),
    detector: alert.detector,
    source: cited ? "Cited" : "Related alert",
    direct,
    time: alert.window_end,
    text: alert.summary,
  }));
  for (const id of new Set(action.evidence_ids)) {
    if (signals.some((s) => s.id === id)) continue;
    const item = items.get(id);
    const alert = incident.data?.alerts.find((a) => a.alert_id === id);
    if (!item && !alert) continue;
    signals.push({
      id,
      href: item ? evidenceHref(currentId, id) : alertHref(currentId, id),
      detector: item?.detector ?? alert?.detector ?? "",
      source: `Cited ${item?.kind.replace("_", " ") ?? "alert"}`,
      direct: item?.entity === targetEntity(action),
      time: item?.time ?? alert?.window_end ?? "",
      text: item ? evidenceSummary(item) || id : alert?.summary || id,
    });
  }
  const missing = action.evidence_ids.filter((id) => !signals.some((signal) => signal.id === id));
  const rows = signals.map((signal) => (
    <li key={signal.id}>
      <Link href={signal.href} className="group block px-5 py-3 transition-colors hover:bg-raised">
        <div className="flex flex-wrap items-center gap-2 text-xs text-faint">
          {signal.detector && <DetectorBadge detector={signal.detector} />}
          <span>{signal.source}</span>
          {signal.direct && <span className="text-dim">· Target match</span>}
          <span className="ml-auto font-mono text-[11px]">{fmtTime(signal.time)}</span>
          <span className="inline-flex items-center gap-1 break-all font-mono text-[11px] text-brand group-hover:underline">
            {signal.id} <IconArrowUpRight size={12} />
          </span>
        </div>
        <p className="mt-1.5 break-words text-sm leading-relaxed text-ink">{signal.text}</p>
      </Link>
    </li>
  ));
  return (
    <Card>
      <CardHeader
        icon={<IconFileSearch size={16} />}
        title="Evidence for this request"
        subtitle="Prioritised by target, citation and detector score"
        action={
          <Link href={incidentHref(currentId, "evidence")} className="inline-flex items-center gap-1 text-xs text-brand hover:underline">
            All evidence <IconArrowRight size={13} />
          </Link>
        }
      />
      {incident.isLoading || evidence.isLoading ? (
        <Skeleton className="m-5 h-24" />
      ) : rows.length ? (
        <>
          <ul className="divide-y divide-line/60">{rows.slice(0, 3)}</ul>
          {rows.length > 3 && (
            <details className="border-t border-line">
              <summary className="cursor-pointer px-5 py-3 text-xs text-brand">
                {rows.length - 3} more {rows.length === 4 ? "citation" : "citations"}
              </summary>
              <ul className="divide-y divide-line/60">{rows.slice(3)}</ul>
            </details>
          )}
        </>
      ) : (
        <EmptyState title="No matching evidence available">Check the incident before deciding.</EmptyState>
      )}
      {(incident.error || evidence.error) && <p role="alert" className="px-5 py-3 text-xs text-warn">Some incident evidence could not be loaded.</p>}
      {missing.length > 0 && !evidence.isLoading && !incident.isLoading && (
        <p className="break-words px-5 py-3 text-xs text-warn">Unavailable citations: {missing.join(", ")}</p>
      )}
    </Card>
  );
}

function Impact({ action }: { action: Action }) {
  const { data, error } = useEntity(targetEntity(action));
  const impact = actionImpact(action.type, data?.host);
  const pending = action.status === "pending_approval";
  const asset = data?.host;
  const context = asset ? [asset.role, asset.owner, `criticality ${asset.criticality}`]
    : data?.user ? [data.user.display_name, data.user.role, data.user.office]
      : [data?.geo?.org, data?.geo?.country, data?.geo?.category];
  return (
    <Card className={pending ? "border-warn/40" : ""}>
      <CardHeader
        icon={<IconShieldBolt size={16} />}
        title="Action impact"
        subtitle={error ? "Asset details unavailable" : context.filter(Boolean).join(" · ")}
      />
      <CardBody className="space-y-4 text-sm leading-relaxed">
        <div>
          <div className="mb-1 text-xs font-medium text-ink">{pending ? "If approved" : "Scope"}</div>
          <p className="text-dim">{impact.approve}</p>
        </div>
        <div>
          <div className="mb-1 text-xs font-medium text-ink">{pending ? "If rejected" : "Without this action"}</div>
          <p className="text-dim">{impact.reject}</p>
          {pending && <p className="mt-1 text-xs text-faint">Rejection applies only to this request. The incident may be reviewed again.</p>}
        </div>
        <ActionDecision key={`${action.action_id}:${action.created_at}`} action={action} />
      </CardBody>
    </Card>
  );
}

function SameTarget({ action, all }: { action: Action; all: Action[] }) {
  const others = all.filter((a) => a.target === action.target && a.action_id !== action.action_id);
  if (!others.length) return null;
  return (
    <Card>
      <CardHeader icon={<IconShieldBolt size={16} />} title={`Other actions on ${action.target}`} subtitle="Everything else the agent and the playbooks asked for on this target" />
      <ul className="divide-y divide-line/60">
        {others.map((a) => (
          <ActionRow key={a.action_id} action={a} compact />
        ))}
      </ul>
    </Card>
  );
}

export function ActionView() {
  const id = useSearchParams().get("id");
  const { data, error, isLoading } = useActions();
  const action = data?.find((a) => a.action_id === id);

  if (!id) return <EmptyState title="No action selected">Pick one on the Actions page.</EmptyState>;
  if (error) return <ErrorState error={error} />;
  if (isLoading || !data)
    return (
      <div className="space-y-4">
        <Skeleton className="h-40 w-full" />
        <Skeleton className="h-80 w-full" />
      </div>
    );
  if (!action) return <EmptyState title={`No action ${id}`}>It is not among the actions of this run.</EmptyState>;

  const meta = ACTION_META[action.type];
  const high = action.impact === "high";
  return (
    <div className="space-y-4">
      <Link href="/actions" className="inline-flex items-center gap-1 text-xs text-dim hover:text-ink">
        <IconArrowLeft size={14} /> Containment actions
      </Link>
      <Card className="relative overflow-hidden">
        <div className={cn("pointer-events-none absolute -right-20 -top-20 size-64 rounded-full blur-3xl", high ? "bg-danger/10" : "bg-ok/10")} />
        <div className="relative space-y-4 p-5">
          <div className="flex flex-wrap items-center gap-2">
            <span className={cn("grid size-10 place-items-center rounded-xl ring-1", high ? "bg-danger/10 text-danger ring-danger/30" : "bg-ok/10 text-ok ring-ok/30")}>
              {meta?.icon}
            </span>
            <motion.h1 initial={{ opacity: 0, x: -6 }} animate={{ opacity: 1, x: 0 }} className="text-xl font-semibold tracking-tight">
              {meta?.label ?? action.type}
            </motion.h1>
            <EntityChip entity={targetEntity(action)} />
            <div className="flex flex-wrap gap-2">
              <ActionStatusBadge status={action.status} />
              <Badge tone={high ? "danger" : "neutral"}>{action.impact} impact</Badge>
            </div>
            <span className="ml-auto font-mono text-xs text-faint">{action.action_id}</span>
          </div>
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
            <Fact label="Requested by">{action.requested_by}</Fact>
            <Fact label="Requested">{fmtDateTime(action.created_at)}</Fact>
            <Fact label={action.status === "executed" ? "Executed" : "Last change"}>
              {fmtDateTime(action.executed_at ?? action.updated_at ?? action.created_at)}
            </Fact>
            <Fact label={action.status === "rejected" ? "Rejected by" : "Approved by"}>{action.approved_by ?? "—"}</Fact>
          </div>
        </div>
      </Card>
      <div className="grid gap-4 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)] lg:items-start">
        <div className="min-w-0 space-y-4">
          {action.incident_id && <SupportingEvidence action={action} incidentId={action.incident_id} />}
          <Card>
            <CardHeader icon={<IconMessage2 size={16} />} title="Requester's rationale" />
            <CardBody>
              <p className="whitespace-pre-wrap break-words text-sm leading-relaxed text-dim">{action.justification || "No rationale was given."}</p>
            </CardBody>
          </Card>
          <History action={action} />
        </div>
        <div className="min-w-0 space-y-4">
          <Impact action={action} />
          {action.incident_id ? <IncidentCard incidentId={action.incident_id} /> : null}
          <SameTarget action={action} all={data} />
        </div>
      </div>
    </div>
  );
}
