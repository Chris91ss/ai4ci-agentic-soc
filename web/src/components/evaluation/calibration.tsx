"use client";

import { IconAdjustmentsHorizontal, IconCalendarWeek, IconClockHour4, IconRadar2, IconScale } from "@tabler/icons-react";
import type { ReactNode } from "react";
import { Bar, BarChart, CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import { Card, CardBody, CardHeader } from "@/components/ui/card";
import type { CalibrationParams, ConfigSummary, Evaluation } from "@/lib/types";

import { ConfigCard, sortConfigs } from "./e2e";
import { axis, configMeta, fmtMinutes, fmtNum, tooltipStyle } from "./shared";

const COLORS = ["#64708a", "#22d3ee"];
const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

function share(values: number[]) {
  const total = values.reduce((a, b) => a + b, 0) || 1;
  return values.map((v) => (100 * v) / total);
}

function Profile({ params, field, title, subtitle, labels, icon }: {
  params: Record<string, CalibrationParams>;
  field: "user_hourly" | "weekly";
  title: string;
  subtitle: string;
  labels: string[];
  icon: ReactNode;
}) {
  const names = Object.keys(params);
  const data = labels.map((label, i) => Object.fromEntries([["x", label], ...names.map((n) => [n, Number(share(params[n][field])[i].toFixed(2))])]));
  const Chart = field === "weekly" ? BarChart : LineChart;
  return (
    <Card>
      <CardHeader icon={icon} title={title} subtitle={subtitle} />
      <CardBody className="h-56">
        <ResponsiveContainer>
          <Chart data={data} margin={{ left: -16, right: 8 }}>
            <CartesianGrid stroke="#222b3a" vertical={false} />
            <XAxis dataKey="x" {...axis} interval={field === "weekly" ? 0 : 2} />
            <YAxis {...axis} unit="%" />
            <Tooltip contentStyle={tooltipStyle} formatter={(v) => `${v}%`} />
            <Legend wrapperStyle={{ fontSize: 11 }} iconType="circle" iconSize={8} />
            {names.map((n, i) =>
              field === "weekly" ? (
                <Bar key={n} dataKey={n} fill={COLORS[i % COLORS.length]} radius={[4, 4, 0, 0]} animationDuration={800} />
              ) : (
                <Line key={n} dataKey={n} stroke={COLORS[i % COLORS.length]} strokeWidth={2} dot={false} animationDuration={800} />
              ),
            )}
          </Chart>
        </ResponsiveContainer>
      </CardBody>
    </Card>
  );
}

function Table({ header, rows }: { header: string[]; rows: string[][] }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-xs">
        <thead className="text-faint">
          <tr className="border-b border-line">
            {header.map((h) => (
              <th key={h} className="px-4 py-2 font-medium">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-line/60">
          {rows.map((row) => (
            <tr key={row.join("|")}>
              {row.map((cell, i) => (
                <td key={i} className={i === 0 ? "px-4 py-2 text-ink" : "px-4 py-2 font-mono"}>
                  {cell}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const pct = (v: number) => `${(100 * v).toFixed(2)}%`;

export function Calibration({ cal, models, e2e }: { cal: NonNullable<Evaluation["calibration"]>; models?: Evaluation["models"]; e2e?: Evaluation["e2e"] }) {
  const names = Object.keys(cal.parameters);
  const params = Object.values(cal.parameters);
  const configs = sortConfigs(Object.keys(cal.e2e.summary));
  const parameterRows = [
    ["Weekend share of the week", ...params.map((p) => `${(share(p.weekly).sort((a, b) => a - b).slice(0, 2).reduce((a, b) => a + b, 0)).toFixed(1)}%`)],
    ["Flow bytes: median, tail alpha", ...params.map((p) => `${fmtNum(p.flow_bytes.median, 0)} B, ${p.flow_bytes.tail_alpha.toFixed(2)}`)],
    ["Flow duration: median", ...params.map((p) => `${fmtNum(p.flow_duration_ms.median, 0)} ms`)],
    ["Sign-in failure rate", ...params.map((p) => pct(p.signin_failure_rate))],
    ["Mobile share of sign-ins", ...params.map((p) => pct(p.mobile_share))],
    ["New country per repeat sign-in (reported only)", ...params.map((p) => pct(p.new_country_rate))],
    ["Process starts per host and hour", ...params.map((p) => fmtNum(p.processes_per_host_hour, 1))],
  ];
  const detectorRows = Object.entries(cal.models.kinds).map(([kind, f]) => {
    const d = models?.kinds[kind];
    return [kind, fmtNum(d?.pr_auc, 3), fmtNum(f.pr_auc, 3), fmtNum(d?.recall_at_threshold, 3), fmtNum(f.recall_at_threshold, 3),
      fmtNum(d?.false_positives_per_day, 1), fmtNum(f.false_positives_per_day, 1)];
  });
  const sideBySide = configs.flatMap((c) =>
    (
      [
        ["default", e2e?.summary[c]],
        [cal.name, cal.e2e.summary[c]],
      ] as [string, ConfigSummary | undefined][]
    )
      .filter(([, s]) => s)
      .map(([label, s]) => [
        configMeta(c).label,
        label,
        `${Math.round(s!.stopped_before_exfiltration * s!.runs)}/${s!.runs}`,
        String(s!.false_containments_total),
        fmtMinutes(s!.mttc_min_median),
        fmtNum(s!.incidents_mean, 1),
      ]),
  );
  return (
    <div className="space-y-4">
      <p className="flex items-center gap-2 text-xs text-dim">
        <IconAdjustmentsHorizontal size={14} className="shrink-0 text-brand" />
        <span>
          The simulator&apos;s benign activity comes from a calibration file: <span className="font-mono">default</span> holds hand-set values
          shaped like the LANL data, <span className="font-mono">{cal.name}</span> was fitted on the public LANL and RBA datasets. The datasets
          were rebuilt with it, M1-M3 retrained, and the evaluation repeated on the same seeds with the same attack. Approvals were automatic
          and at once.
        </span>
      </p>
      <div className="grid gap-4 xl:grid-cols-2">
        <Profile params={cal.parameters} field="user_hourly" title="Users' activity by hour" subtitle="Share of the day's activity per hour (local time)" labels={Array.from({ length: 24 }, (_, h) => `${h}`)} icon={<IconClockHour4 size={16} />} />
        <Profile params={cal.parameters} field="weekly" title="Activity by weekday" subtitle="Share of a week's activity per day" labels={WEEKDAYS} icon={<IconCalendarWeek size={16} />} />
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader icon={<IconScale size={16} />} title="Parameters" subtitle={params.map((p, i) => `${names[i]}: ${p.source}`).join(" · ")} />
          <Table header={["Parameter", ...names]} rows={parameterRows} />
        </Card>
        <Card>
          <CardHeader icon={<IconRadar2 size={16} />} title="Detectors on their test weeks" subtitle="Each calibration's models on its own held-out weeks" />
          <Table header={["Detector", "PR-AUC default", `PR-AUC ${cal.name}`, "Recall default", `Recall ${cal.name}`, "FP/day default", `FP/day ${cal.name}`]} rows={detectorRows} />
        </Card>
      </div>
      <div className={`grid gap-4 ${configs.length > 2 ? "xl:grid-cols-3" : "xl:grid-cols-2"}`}>
        {configs.map((c, i) => (
          <ConfigCard key={c} config={c} s={cal.e2e.summary[c]} index={i} />
        ))}
      </div>
      <Card>
        <CardHeader icon={<IconScale size={16} />} title="Both calibrations" subtitle="The same seeds and attack on each calibration" />
        <Table header={["Configuration", "Calibration", "Stopped before exfiltration", "False containments", "MTTC (median)", "Incidents per run"]} rows={sideBySide} />
      </Card>
    </div>
  );
}
