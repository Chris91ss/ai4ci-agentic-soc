"use client";

import { IconHourglass, IconScale, IconUserCheck } from "@tabler/icons-react";
import { motion } from "framer-motion";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import { Badge } from "@/components/ui/badge";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import type { Evaluation, ReviewSession } from "@/lib/types";

import { STAGE_LABEL, axis, configMeta, fmtMinutes, fmtNum, fmtP, tooltipStyle } from "./shared";

const TEST_LABEL: Record<string, string> = {
  false_containments: "False containments",
  furthest_stage_index: "Furthest attack stage",
  exfil_gb: "Exfiltrated GB",
  mttc_min: "Time to containment (min)",
  incidents: "Incidents",
};

/** A configuration without its approval option, and when its held actions were approved. */
function approvalOf(config: string) {
  let delay = 0;
  let label = "at once";
  const base: string[] = [];
  for (const part of config.split("+")) {
    if (part.startsWith("delay")) {
      delay = Number(part.slice(5));
      label = `after ${part.slice(5)} min`;
    } else if (part === "noanalyst") {
      delay = Number.POSITIVE_INFINITY;
      label = "never";
    } else base.push(part);
  }
  return { base: base.join("+"), delay, label };
}

function compareApproval(a: string, b: string) {
  const x = approvalOf(a);
  const y = approvalOf(b);
  return x.base.localeCompare(y.base) || x.delay - y.delay;
}

function byApproval(configs: string[]) {
  return [...configs].sort(compareApproval);
}

/** The configuration with a delay in a paired test's name, such as agent_vs_agent+delay15. */
const delayedOf = (pair: string) => pair.split("_vs_")[1] ?? pair;

function DelayChart({ summary }: { summary: NonNullable<Evaluation["approval_delay"]>["summary"] }) {
  const configs = byApproval(Object.keys(summary));
  const bases = [...new Set(configs.map((c) => approvalOf(c).base))];
  const labels = [...new Set(configs.map((c) => approvalOf(c).label))];
  const data = labels.map((label) => {
    const row: Record<string, string | number | null> = { label };
    for (const base of bases) {
      const config = configs.find((c) => approvalOf(c).base === base && approvalOf(c).label === label);
      row[base] = config ? summary[config].furthest_stage_mean : null;
    }
    return row;
  });
  return (
    <Card>
      <CardHeader
        icon={<IconHourglass size={16} />}
        title="How far the attacker got"
        subtitle="Furthest attack stage (mean of 9) when held actions are approved at once, after a delay, or never"
      />
      <CardBody>
        <div className="h-64">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={data} margin={{ left: -10, right: 8, top: 4 }}>
              <CartesianGrid stroke="#222b3a" vertical={false} />
              <XAxis dataKey="label" {...axis} />
              <YAxis {...axis} domain={[0, 9]} allowDecimals={false} />
              <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "rgba(148,163,184,0.06)" }} />
              <Legend wrapperStyle={{ fontSize: 11 }} />
              {bases.map((base) => (
                <Bar key={base} dataKey={base} name={configMeta(base).short} fill={configMeta(base).color} radius={[4, 4, 0, 0]} />
              ))}
            </BarChart>
          </ResponsiveContainer>
        </div>
      </CardBody>
    </Card>
  );
}

function DelayTable({ summary }: { summary: NonNullable<Evaluation["approval_delay"]>["summary"] }) {
  const configs = byApproval(Object.keys(summary));
  return (
    <Card>
      <CardHeader
        icon={<IconHourglass size={16} />}
        title="Approval delay (stand-in analyst)"
        subtitle="The end-to-end seeds; a stand-in approves every held action after a fixed time, so this measures response time, not decisions"
      />
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="text-faint">
            <tr className="border-b border-line">
              {["Configuration", "Approved", "Stopped before exfiltration", "MTTC (median)", "Furthest stage", "Exfiltrated (mean)", "False containments", "Held per run", "Still waiting"].map(
                (h) => (
                  <th key={h} className="px-4 py-2 font-medium">
                    {h}
                  </th>
                ),
              )}
            </tr>
          </thead>
          <tbody className="divide-y divide-line/60">
            {configs.map((config, i) => {
              const s = summary[config];
              const { base, label } = approvalOf(config);
              const stopped = Math.round(s.stopped_before_exfiltration * s.runs);
              return (
                <motion.tr key={config} initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: i * 0.04 }}>
                  <td className="px-4 py-2 text-ink">{configMeta(base).short}</td>
                  <td className="px-4 py-2">
                    <Badge tone={label === "at once" ? "neutral" : label === "never" ? "danger" : "warn"}>{label}</Badge>
                  </td>
                  <td className={stopped === s.runs ? "px-4 py-2 font-mono text-ok" : "px-4 py-2 font-mono text-danger"}>
                    {stopped}/{s.runs}
                  </td>
                  <td className="px-4 py-2 font-mono">{fmtMinutes(s.mttc_min_median)}</td>
                  <td className="px-4 py-2 font-mono">{fmtNum(s.furthest_stage_mean, 1)}</td>
                  <td className={s.exfil_gb_mean ? "px-4 py-2 font-mono text-danger" : "px-4 py-2 font-mono"}>{fmtNum(s.exfil_gb_mean)} GB</td>
                  <td className="px-4 py-2 font-mono">{fmtNum(s.false_containments_mean, 1)}</td>
                  <td className="px-4 py-2 font-mono">{fmtNum(s.approvals?.needed_mean, 1)}</td>
                  <td className="px-4 py-2 font-mono">{fmtNum(s.approvals?.waiting_mean, 1)}</td>
                </motion.tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

function DelayTests({ tests }: { tests: NonNullable<Evaluation["approval_delay"]>["tests"] }) {
  return (
    <Card>
      <CardHeader
        icon={<IconScale size={16} />}
        title="Against approval at once"
        subtitle="Paired Wilcoxon signed-rank tests over the seeds (median difference: at once minus the delay)"
      />
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="text-faint">
            <tr className="border-b border-line">
              {["Configuration", "Approved", "Metric", "Pairs", "Median difference", "p-value", ""].map((h) => (
                <th key={h} className="px-4 py-2 font-medium">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-line/60">
            {Object.entries(tests)
              .sort(([a], [b]) => compareApproval(delayedOf(a), delayedOf(b)))
              .flatMap(([pair, metrics]) => {
              const delayed = approvalOf(delayedOf(pair));
              return Object.entries(metrics).map(([metric, t]) => (
                <tr key={`${pair}-${metric}`}>
                  <td className="px-4 py-2 text-ink">{configMeta(delayed.base).short}</td>
                  <td className="px-4 py-2">{delayed.label}</td>
                  <td className="px-4 py-2">{TEST_LABEL[metric] ?? metric}</td>
                  <td className="px-4 py-2 font-mono">{t.n}</td>
                  <td className="px-4 py-2 font-mono">{fmtNum(t.median_difference)}</td>
                  <td className="px-4 py-2 font-mono">{fmtP(t.p_value)}</td>
                  <td className="px-4 py-2">
                    {t.p_value !== null && t.p_value < 0.05 ? <Badge tone="warn">significant</Badge> : <Badge>n.s.</Badge>}
                  </td>
                </tr>
              ));
            })}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

function sessionConfig(s: ReviewSession): string {
  if (!s.mode) return "—";
  if (s.mode !== "agent") return configMeta(s.mode).label;
  return configMeta(s.llm && s.llm !== "scripted" ? `agent:${s.llm.replace(/^ollama:/, "")}` : "agent").label;
}

function Sessions({ sessions }: { sessions: ReviewSession[] }) {
  return (
    <Card>
      <CardHeader
        icon={<IconUserCheck size={16} />}
        title="Analyst sessions (live demo)"
        subtitle="One of us decides every held action in the console without the ground truth; the clock stops while an action waits"
      />
      {sessions.length === 0 ? (
        <CardBody>
          <p className="text-xs text-dim">No sessions recorded yet. A session takes three steps:</p>
          <ol className="mt-3 list-decimal space-y-2 pl-5 text-xs text-dim">
            <li>
              Start the live demo on a seed nobody has looked at, with <code className="font-mono text-ink">soc demo --seed 601 --pause-for-approval --hold-all</code>. With{" "}
              <code className="font-mono text-ink">--hold-all</code> every action waits for you, not only the high-impact ones.
            </li>
            <li>Approve or reject every held action on the Actions page. The clock waits while an action is held, so take the time you need.</li>
            <li>
              Stop the demo and score the decisions against the ground truth with{" "}
              <code className="font-mono text-ink">soc evaluate review --name ana1 --analyst ana</code>.
            </li>
          </ol>
        </CardBody>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-faint">
              <tr className="border-b border-line">
                {["Session", "Analyst", "Configuration", "Actions that wait", "Held", "Correct", "Wrong approvals", "Wrong rejections", "Not decided", "Response (median)", "Response (p95)", "Attack"].map((h) => (
                  <th key={h} className="px-4 py-2 font-medium">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {sessions.map((s) => (
                <tr key={s.name}>
                  <td className="px-4 py-2 text-ink">{s.name}</td>
                  <td className="px-4 py-2">{s.analyst ?? "—"}</td>
                  <td className="px-4 py-2">{sessionConfig(s)}</td>
                  <td className="px-4 py-2">{s.hold_all ? "all" : "high impact"}</td>
                  <td className="px-4 py-2 font-mono">{s.held}</td>
                  <td className="px-4 py-2 font-mono">
                    {s.correct}/{s.decided}
                  </td>
                  <td className={s.wrong_approvals ? "px-4 py-2 font-mono text-danger" : "px-4 py-2 font-mono"}>{s.wrong_approvals}</td>
                  <td className={s.wrong_rejections ? "px-4 py-2 font-mono text-danger" : "px-4 py-2 font-mono"}>{s.wrong_rejections}</td>
                  <td className="px-4 py-2 font-mono">{s.waiting}</td>
                  <td className="px-4 py-2 font-mono">{s.response_s_median === null ? "—" : `${fmtNum(s.response_s_median, 0)} s`}</td>
                  <td className="px-4 py-2 font-mono">{s.response_s_p95 === null ? "—" : `${fmtNum(s.response_s_p95, 0)} s`}</td>
                  <td className="px-4 py-2">{STAGE_LABEL[s.campaign.furthest_stage ?? "none"]}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

export function HumanReview({ delays, review }: { delays?: Evaluation["approval_delay"]; review?: Evaluation["review"] }) {
  const sessions = review?.sessions ?? [];
  return (
    <div className="space-y-4">
      <p className="flex items-center gap-2 text-xs text-dim">
        <IconUserCheck size={14} className="text-brand" />
        Results that depend on the analyst, kept apart from the other tabs, where every held action was approved automatically and at once.
      </p>
      {sessions.length ? (
        <>
          <Sessions sessions={sessions} />
          {delays ? <DelayChart summary={delays.summary} /> : null}
        </>
      ) : (
        <div className={delays ? "grid gap-4 xl:grid-cols-2" : undefined}>
          {delays ? <DelayChart summary={delays.summary} /> : null}
          <Sessions sessions={sessions} />
        </div>
      )}
      {delays ? <DelayTable summary={delays.summary} /> : null}
      {delays && Object.keys(delays.tests ?? {}).length ? <DelayTests tests={delays.tests} /> : null}
    </div>
  );
}
