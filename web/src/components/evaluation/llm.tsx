"use client";

import { IconCpu2, IconScale } from "@tabler/icons-react";
import { motion } from "framer-motion";

import { Badge } from "@/components/ui/badge";
import { Card, CardHeader } from "@/components/ui/card";
import { fmtDuration, fmtPercent } from "@/lib/format";
import type { Evaluation, EvalRun, PairedTest } from "@/lib/types";

import { ConfigCard, TEST_LABEL, sortConfigs } from "./e2e";
import { STAGE_COLOR, STAGE_LABEL, configMeta, fmtMinutes, fmtNum, fmtP } from "./shared";

function RunCell({ run }: { run?: EvalRun }) {
  if (!run) return <td className="px-4 py-2 text-faint">—</td>;
  if (run.error)
    return (
      <td className="px-4 py-2 text-danger" title={run.error}>
        failed
      </td>
    );
  const stage = run.furthest_stage ?? "none";
  return (
    <td className="px-4 py-2">
      <div className="flex items-center gap-2">
        <span className="size-2 shrink-0 rounded-full" style={{ background: STAGE_COLOR[stage] }} />
        <span className="text-ink">{STAGE_LABEL[stage]}</span>
        {run.exfil_gb ? <span className="font-mono text-danger">{run.exfil_gb} GB</span> : null}
      </div>
      <div className="mt-0.5 flex flex-wrap gap-x-3 font-mono text-[11px] text-faint">
        <span>MTTC {fmtMinutes(run.mttc_min)}</span>
        <span className={run.false_containments ? "text-danger" : undefined}>FC {run.false_containments}</span>
        {run.agent ? <span>F1 {fmtNum(run.agent.verdict.f1)}</span> : null}
        {run.agent ? <span>latency {fmtDuration(run.agent.latency_mean_s)}</span> : null}
        {run.agent?.invalid_tool_call_rate ? <span>invalid calls {fmtPercent(run.agent.invalid_tool_call_rate, 1)}</span> : null}
      </div>
    </td>
  );
}

function Tests({ tests }: { tests: Record<string, Record<string, PairedTest>> }) {
  return (
    <Card>
      <CardHeader
        icon={<IconScale size={16} />}
        title="Paired tests over the seeds"
        subtitle="Wilcoxon signed-rank tests (median difference: the first configuration minus the second)"
      />
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="text-faint">
            <tr className="border-b border-line">
              {["Comparison", "Metric", "Pairs", "Median difference", "p-value", ""].map((h) => (
                <th key={h} className="px-4 py-2 font-medium">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-line/60">
            {Object.entries(tests).flatMap(([pair, metrics]) => {
              const [first, second] = pair.split("_vs_");
              return Object.entries(metrics).map(([metric, t]) => (
                <tr key={`${pair}-${metric}`}>
                  <td className="px-4 py-2 text-ink">
                    {configMeta(first).short} vs {configMeta(second ?? "").short}
                  </td>
                  <td className="px-4 py-2">{TEST_LABEL[metric] ?? metric}</td>
                  <td className="px-4 py-2 font-mono">{t.n}</td>
                  <td className="px-4 py-2 font-mono">{fmtNum(t.median_difference)}</td>
                  <td className="px-4 py-2 font-mono">{fmtP(t.p_value)}</td>
                  <td className="px-4 py-2">
                    {t.p_value !== null && t.p_value < 0.05 ? <Badge tone="ok">significant</Badge> : <Badge>n.s.</Badge>}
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

export function LocalLlm({ llm, e2e }: { llm: NonNullable<Evaluation["llm"]>; e2e?: Evaluation["e2e"] }) {
  const configs = sortConfigs(Object.keys(llm.summary));
  const llmConfigs = configs.filter((c) => c !== "agent");
  const seeds = [...new Set(llm.runs.map((r) => r.seed))].sort((a, b) => a - b);
  const scripted = (seed: number) => e2e?.runs.find((r) => r.config === "agent" && r.seed === seed);
  return (
    <div className="space-y-4">
      <p className="text-xs text-dim">
        The same closed loop with the triage agent on a local model served by Ollama instead of the scripted reference analyst. Every LLM call
        is charged in simulated time, so slower reasoning gives the attacker more time; malformed tool calls are rejected by the MCP layer.
      </p>
      <div className={`grid gap-4 ${configs.length >= 4 ? "md:grid-cols-2 xl:grid-cols-4" : configs.length > 2 ? "xl:grid-cols-3" : "xl:grid-cols-2"}`}>
        {configs.map((c, i) => (
          <ConfigCard key={c} config={c} s={llm.summary[c]} index={i} />
        ))}
      </div>
      <Card>
        <CardHeader icon={<IconCpu2 size={16} />} title="Per seed" subtitle="The scripted analyst against the local LLMs on the same seeds" />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-faint">
              <tr className="border-b border-line">
                <th className="px-4 py-2 font-medium">Seed</th>
                <th className="px-4 py-2 font-medium">{configMeta("agent").short}</th>
                {llmConfigs.map((c) => (
                  <th key={c} className="px-4 py-2 font-medium">
                    {configMeta(c).label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {seeds.map((seed, i) => (
                <motion.tr key={seed} initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: i * 0.05 }}>
                  <td className="px-4 py-2 font-mono text-ink">{seed}</td>
                  <RunCell run={scripted(seed)} />
                  {llmConfigs.map((c) => (
                    <RunCell key={c} run={llm.runs.find((r) => r.seed === seed && r.config === c)} />
                  ))}
                </motion.tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
      {llm.tests && Object.keys(llm.tests).length ? <Tests tests={llm.tests} /> : null}
    </div>
  );
}
