"use client";

import {
  IconArrowLeft,
  IconBolt,
  IconChevronRight,
  IconCpu,
  IconDeviceDesktop,
  IconFingerprint,
  IconNetwork,
  IconServer,
  IconStack2,
  IconTimeline,
  IconUser,
  IconWorld,
} from "@tabler/icons-react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useMemo, useState, type ReactNode } from "react";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis } from "recharts";

import { ActionRow } from "@/components/incident/response";
import { PriorityBadge, StatusBadge, STREAM_META, VerdictBadge } from "@/components/soc/badges";
import { RiskBar } from "@/components/soc/risk";
import { Badge } from "@/components/ui/badge";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/states";
import { Segmented, Tooltip as Hint } from "@/components/ui/tabs";
import { activityBins, groupActivity } from "@/lib/activity";
import { fmtBytes, fmtTime } from "@/lib/format";
import { useEntity, useHealth, useTimeline } from "@/lib/queries";
import type { Stream, TimelineEvent } from "@/lib/types";
import { cn, incidentHref } from "@/lib/utils";

function Info({ label, value }: { label: string; value: ReactNode }) {
  if (value === null || value === undefined || value === "") return null;
  return (
    <div className="flex justify-between gap-3 py-1.5 text-sm">
      <span className="text-faint">{label}</span>
      <span className="truncate text-right font-mono text-ink">{value}</span>
    </div>
  );
}

function describe(e: TimelineEvent): string {
  const d = e as Record<string, unknown>;
  if (e.stream === "signin")
    return `${d.user_id} · ${d.logon_type} ${d.outcome}${d.failure_reason ? ` (${d.failure_reason})` : ""} from ${d.src_ip}${d.src_country ? ` ${d.src_country}` : ""}${d.dst_host ? ` → ${d.dst_host}` : ""}`;
  if (e.stream === "flow")
    return `${d.src_ip} → ${d.dst_ip}:${d.dst_port} ${d.service ?? ""} · ${fmtBytes(Number(d.bytes_out ?? 0))} out / ${fmtBytes(Number(d.bytes_in ?? 0))} in${d.dst_org ? ` · ${d.dst_org}` : ""}`;
  const cmd = d.command_line as unknown;
  const text = typeof cmd === "object" && cmd && "$untrusted" in cmd ? String((cmd as { $untrusted: string }).$untrusted) : String(cmd ?? "");
  return `${d.parent_name} → ${d.process_name} as ${d.user_id} · ${text}`;
}

const STREAM_ICON: Record<string, ReactNode> = {
  signin: <IconFingerprint size={13} />,
  flow: <IconNetwork size={13} />,
  process: <IconCpu size={13} />,
};

const STREAMS: Stream[] = ["signin", "flow", "process"];

function EventLine({ event }: { event: TimelineEvent }) {
  const label = describe(event);
  return (
    <div className="flex flex-wrap items-baseline gap-x-3 py-1.5 text-xs leading-5">
      <time dateTime={event.event_time} className="font-mono text-faint">{fmtTime(event.event_time, "EEE HH:mm:ss")}</time>
      <span className="min-w-40 flex-1 break-words text-dim">{label}</span>
    </div>
  );
}

function ActivityRow({ events }: { events: TimelineEvent[] }) {
  const first = events[0];
  const last = events[events.length - 1];
  const stream = STREAM_META[first.stream];
  const label = first.stream === "flow"
    ? `${first.src_ip} → ${first.dst_ip}:${first.dst_port} ${first.service ?? ""}${first.dst_host ? ` · ${first.dst_host}` : ""}`
    : describe(first);
  return (
    <li className="flex gap-3 py-1">
      <span className="mt-1 grid size-6 shrink-0 place-items-center rounded-md bg-raised ring-1 ring-line" style={{ color: stream.color }}>
        {STREAM_ICON[first.stream]}
      </span>
      <div className="min-w-0 flex-1">
        {events.length === 1 ? (
          <EventLine event={first} />
        ) : (
          <details className="group">
            <summary className="flex cursor-pointer list-none items-center gap-2 rounded-lg py-1.5 text-xs hover:bg-raised [&::-webkit-details-marker]:hidden">
              <div className="min-w-0 flex-1">
                <div className="break-words text-ink">{label}</div>
                <div className="mt-1 font-mono text-[11px] text-faint">{fmtTime(last.event_time)} → {fmtTime(first.event_time)}</div>
              </div>
              <Badge tone={stream.tone}>×{events.length} similar {stream.label.toLowerCase()}</Badge>
              <IconChevronRight size={15} className="shrink-0 text-faint group-open:rotate-90" />
            </summary>
            <ol className="my-1 border-l border-line-strong pl-3">
              {events.map((event) => <li key={event.event_id}><EventLine event={event} /></li>)}
            </ol>
          </details>
        )}
      </div>
    </li>
  );
}

function Activity({
  events, start, end, grouped, setGrouped, selected, setSelected,
}: {
  events: TimelineEvent[];
  start: string;
  end: string;
  grouped: boolean;
  setGrouped: (value: boolean) => void;
  selected: number | null;
  setSelected: (value: number | null) => void;
}) {
  const bins = useMemo(() => activityBins(events, Date.parse(start), Date.parse(end)), [events, start, end]);
  const peak = Math.max(1, ...bins.map((bin) => bin.events.length));
  const active = selected === null ? null : bins[selected];
  const visible = active?.events ?? events;
  const groups = useMemo(() => grouped ? groupActivity(visible) : visible.map((e) => [e]), [grouped, visible]);
  return (
    <>
      <div className="space-y-2 border-b border-line px-5 py-3">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="font-medium text-ink">{events.length} loaded events</span>
          <div className="flex gap-3 text-faint">
            {STREAMS.map((stream) => (
              <span key={stream} className="inline-flex items-center gap-1">
                <span className="size-1.5 rounded-full" style={{ backgroundColor: STREAM_META[stream].color }} />
                {STREAM_META[stream].label}
              </span>
            ))}
          </div>
        </div>
        <div role="group" aria-label="Activity by time, UTC. Select a bar to filter." className="flex h-14 items-stretch gap-0.5">
          {bins.map((bin, i) => {
            const counts = STREAMS.filter((s) => bin.counts[s]).map((s) => `${bin.counts[s]} ${STREAM_META[s].label.toLowerCase()}`);
            const label = `${fmtTime(bin.start)} to ${fmtTime(bin.end)} UTC: ${counts.join(", ") || "No loaded events"}`;
            return (
              <Hint key={i} content={label}>
                <button
                  type="button"
                  disabled={!bin.events.length && selected !== i}
                  aria-pressed={selected === i}
                  aria-label={label}
                  onClick={() => setSelected(selected === i ? null : i)}
                  className={cn(
                    "flex min-w-0 flex-1 flex-col-reverse overflow-hidden rounded-sm bg-raised enabled:cursor-pointer enabled:hover:ring-1 enabled:hover:ring-brand",
                    selected === i && "ring-1 ring-brand",
                    active && selected !== i && "opacity-50",
                  )}
                >
                  {STREAMS.map((s) => (
                    <span key={s} className="w-full" style={{ height: `${(bin.counts[s] / peak) * 100}%`, backgroundColor: STREAM_META[s].color }} />
                  ))}
                </button>
              </Hint>
            );
          })}
        </div>
        <div className="flex justify-between font-mono text-[11px] text-faint">
          {[start, bins[12].start, end].map((t) => <span key={t}>{fmtTime(t)}</span>)}
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-dim">
          {active ? (
            <button onClick={() => setSelected(null)} className="text-brand hover:underline">
              {active.events.length} events · {fmtTime(active.start)} – {fmtTime(active.end)} UTC · Clear filter
            </button>
          ) : <span>Select a bar to narrow the timeline · UTC</span>}
          <label className="flex items-center gap-1.5">
            <input type="checkbox" checked={grouped} onChange={(e) => setGrouped(e.target.checked)} className="accent-brand" />
            Group repeats
          </label>
        </div>
      </div>
      <ol className="max-h-[530px] divide-y divide-line/60 overflow-y-auto px-5 py-1">
        {groups.map((group) => <ActivityRow key={group[0].event_id} events={group} />)}
      </ol>
    </>
  );
}

function EntityTimeline({ entity }: { entity: string }) {
  const { data: health } = useHealth();
  const [hours, setHours] = useState("24");
  const [grouped, setGrouped] = useState(true);
  // Don't slide a selected interval forward on the next live clock tick.
  const [filter, setFilter] = useState<{ bin: number; end: string } | null>(null);
  const end = filter?.end ?? health?.now;
  const start = end ? new Date(Date.parse(end) - Number(hours) * 3_600_000).toISOString() : undefined;
  const { data, isLoading, error } = useTimeline(end ? entity : null, start, end);
  const [stream, setStream] = useState("all");
  const events = useMemo(() => (data?.events ?? []).filter((e) => stream === "all" || e.stream === stream), [data, stream]);
  return (
    <Card>
      <CardHeader
        icon={<IconTimeline size={16} />}
        title="Timeline"
        className="flex-wrap items-center"
        subtitle={data?.addresses.length ? (
          <Hint content={data.addresses.join(", ")}>
            <span tabIndex={0} className="cursor-help underline decoration-dotted underline-offset-2">
              {data.addresses.length} {data.addresses.length === 1 ? "address" : "addresses"} used
            </span>
          </Hint>
        ) : "Events across the three streams"}
        action={
          <div className="flex flex-wrap gap-2">
            <Segmented
              id="tl-stream"
              value={stream}
              onChange={(value) => { setFilter(null); setStream(value); }}
              options={[
                { value: "all", label: "All" },
                { value: "signin", label: "Sign-ins" },
                { value: "flow", label: "Flows" },
                { value: "process", label: "Processes" },
              ]}
            />
            <Segmented
              id="tl-hours"
              value={hours}
              onChange={(value) => { setFilter(null); setHours(value); }}
              options={[
                { value: "6", label: "6 h" },
                { value: "24", label: "24 h" },
                { value: "72", label: "72 h" },
              ]}
            />
          </div>
        }
      />
      {error ? (
        <ErrorState error={error} />
      ) : isLoading || !start || !end ? (
        <div className="space-y-2 p-5">
          {Array.from({ length: 8 }, (_, i) => (
            <Skeleton key={i} className="h-8 w-full" />
          ))}
        </div>
      ) : events.length ? (
        <Activity
          events={events}
          start={start}
          end={end}
          grouped={grouped}
          setGrouped={setGrouped}
          selected={filter?.bin ?? null}
          setSelected={(bin) => setFilter(bin === null ? null : { bin, end })}
        />
      ) : (
        <EmptyState icon={<IconTimeline size={20} />} title="No events in this window" />
      )}
    </Card>
  );
}

export function EntityView() {
  const entity = useSearchParams().get("e");
  const { data, error, isLoading } = useEntity(entity);
  if (!entity) return <EmptyState title="No entity selected" />;
  if (error) return <ErrorState error={error} />;
  if (isLoading || !data) return <Skeleton className="h-96 w-full" />;
  const value = entity.split(":").slice(1).join(":");
  const icon =
    data.kind === "user" ? <IconUser size={22} /> : data.kind === "host" ? (value.startsWith("WS-") ? <IconDeviceDesktop size={22} /> : <IconServer size={22} />) : <IconWorld size={22} />;
  const hours = (data.baseline?.local_hours ?? []).map((n, h) => ({ h, n }));
  return (
    <div className="space-y-4">
      <Link href="/entities" className="inline-flex items-center gap-1 text-xs text-dim hover:text-ink">
        <IconArrowLeft size={14} /> Entities
      </Link>
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[380px_minmax(0,1fr)]">
        <div className="min-w-0 space-y-4">
          <Card>
            <CardBody className="space-y-4">
              <div className="flex items-center gap-3">
                <span className="grid size-12 place-items-center rounded-xl bg-brand/10 text-brand ring-1 ring-brand/30">{icon}</span>
                <div className="min-w-0">
                  <h1 className="truncate font-mono text-lg font-semibold">{value}</h1>
                  <div className="flex flex-wrap gap-1">
                    <Badge>{data.kind}</Badge>
                    {data.account_kind ? <Badge tone={data.account_kind === "admin" ? "warn" : "neutral"}>{data.account_kind}</Badge> : null}
                    {data.host ? <Badge tone={data.host.criticality >= 4 ? "danger" : "neutral"}>criticality {data.host.criticality}</Badge> : null}
                  </div>
                </div>
              </div>
              <div className="divide-y divide-line/60">
                {data.user ? (
                  <>
                    <Info label="Name" value={data.user.display_name} />
                    <Info label="Role" value={data.user.role} />
                    <Info label="Department" value={data.user.department} />
                    <Info label="Office" value={data.user.office} />
                    <Info label="Workstation" value={data.user.workstation} />
                    <Info label="Admin account" value={data.user.admin_account} />
                  </>
                ) : null}
                {data.host ? (
                  <>
                    <Info label="Kind" value={data.host.kind} />
                    <Info label="Role" value={data.host.role} />
                    <Info label="Zone" value={data.host.zone} />
                    <Info label="OS" value={data.host.os} />
                    <Info label="Owner" value={data.host.owner} />
                    <Info label="Static IP" value={data.host.static_ip} />
                    <Info label="Office" value={data.host.office} />
                  </>
                ) : null}
                {data.kind === "ip" ? (
                  <>
                    <Info label="Zone" value={data.zone} />
                    <Info label="Organisation" value={data.geo?.org} />
                    <Info label="Location" value={data.geo ? `${data.geo.city}, ${data.geo.country}` : null} />
                    <Info label="ASN" value={data.geo?.asn} />
                    <Info label="Category" value={data.geo?.category} />
                  </>
                ) : null}
              </div>
            </CardBody>
          </Card>
          {data.baseline ? (
            <Card>
              <CardHeader icon={<IconFingerprint size={16} />} title="Sign-in baseline" subtitle={`${data.baseline.successful_signins} successful sign-ins in the history`} />
              <CardBody className="space-y-3">
                <div className="h-28">
                  <ResponsiveContainer>
                    <BarChart data={hours}>
                      <XAxis dataKey="h" stroke="var(--color-faint)" fontSize={10} tickLine={false} axisLine={false} interval={3} />
                      <Tooltip
                        cursor={{ fill: "#1a2230" }}
                        contentStyle={{ background: "#151b26", border: "1px solid #2e394c", borderRadius: 8, fontSize: 11 }}
                        labelFormatter={(h) => `${h}:00 local`}
                      />
                      <Bar dataKey="n" fill="#a78bfa" radius={[3, 3, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
                <div className="flex flex-wrap gap-1">
                  {Object.entries(data.baseline.usual_countries).map(([country, n]) => (
                    <Badge key={country} tone="signin">
                      {country} · {n}
                    </Badge>
                  ))}
                  {data.baseline.logon_types.map((t) => (
                    <Badge key={t}>{t}</Badge>
                  ))}
                </div>
              </CardBody>
            </Card>
          ) : null}
          <Card>
            <CardHeader icon={<IconBolt size={16} />} title="Actions on this entity" subtitle={`${data.actions.length} action${data.actions.length === 1 ? "" : "s"}`} />
            {data.actions.length ? (
              <ul className="divide-y divide-line/60">
                {data.actions.map((a) => (
                  <ActionRow key={a.action_id} action={a} compact />
                ))}
              </ul>
            ) : (
              <EmptyState title="Never contained" />
            )}
          </Card>
        </div>
        <div className="min-w-0 space-y-4">
          <Card>
            <CardHeader icon={<IconStack2 size={16} />} title="Incidents" subtitle={`${data.incidents.length} incidents involve ${value}`} />
            {data.incidents.length ? (
              <ul className="divide-y divide-line/60">
                {data.incidents.map((incident) => (
                  <li key={incident.incident_id}>
                    <Link href={incidentHref(incident.incident_id)} className={cn("flex flex-wrap items-center gap-2 px-5 py-3 transition-colors hover:bg-raised/50")}>
                      <PriorityBadge priority={incident.priority} />
                      <span className="font-mono text-sm text-brand">{incident.incident_id}</span>
                      <StatusBadge status={incident.status} />
                      <VerdictBadge verdict={incident.verdict} />
                      <span className="order-last w-full truncate text-xs text-dim sm:order-none sm:min-w-0 sm:flex-1">{incident.summary.split(" | ")[0]}</span>
                      <RiskBar risk={incident.risk} />
                    </Link>
                  </li>
                ))}
              </ul>
            ) : (
              <EmptyState title="No incidents" />
            )}
          </Card>
          <EntityTimeline key={entity} entity={entity} />
        </div>
      </div>
    </div>
  );
}
