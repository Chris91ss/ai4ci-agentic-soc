"use client";

import {
  IconBroadcast,
  IconClock,
  IconCommand,
  IconPlayerPause,
  IconPlayerPlay,
  IconPlayerSkipForward,
  IconRefresh,
  IconRobot,
  IconSearch,
} from "@tabler/icons-react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { motion } from "framer-motion";
import { toast } from "sonner";

import { Badge, Dot } from "@/components/ui/badge";
import { Segmented, Tooltip } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { fmtTime } from "@/lib/format";
import { useLive } from "@/lib/live";
import { keys, useHealth } from "@/lib/queries";

import { ApprovalInbox } from "./approval-alerts";

const perSecond = (speed: number) => (speed >= 3600 ? `${speed / 3600} h/s` : `${speed / 60} min/s`);

function SpeedPicker({ id, speed, options, onChange }: { id: string; speed: number; options: number[]; onChange: (value: number) => void }) {
  return (
    <>
      <select
        aria-label="Simulation speed"
        value={speed}
        onChange={(e) => onChange(Number(e.target.value))}
        className="h-8 rounded-lg bg-raised px-1 text-xs text-dim ring-1 ring-line md:hidden"
      >
        {options.map((s) => <option key={s} value={s}>{perSecond(s)}</option>)}
      </select>
      <div className="hidden md:flex">
        <Segmented
          id={id}
          value={String(speed)}
          onChange={(v) => onChange(Number(v))}
          options={options.map((s, i) => ({
            value: String(s),
            label: i === options.length - 1 ? <span className="inline-flex items-center gap-1"><IconPlayerSkipForward size={12} />{perSecond(s)}</span> : perSecond(s),
          }))}
        />
      </div>
    </>
  );
}

/** The live demo's speed: up to five times the speed it started at. The clock still stops for
 * every action that waits for the analyst. */
function LiveSpeed({ speed, base }: { speed: number; base: number }) {
  const client = useQueryClient();
  const change = useMutation({
    mutationFn: (value: number) => api.setSpeed(value),
    onSuccess: () => client.invalidateQueries({ queryKey: keys.health }),
    onError: (error) => toast.error("Could not change simulation speed", { description: error.message }),
  });
  const speeds = [base, base * 2.5, base * 5].filter((s) => s > 0 && s <= 3600);
  return <SpeedPicker id="live-speed" speed={speed} options={speeds} onChange={change.mutate} />;
}

export function Topbar({ onSearch }: { onSearch: () => void }) {
  const live = useLive();
  const { data: health } = useHealth();
  const clock = live.mode === "replay" ? live.clock : (live.clock ?? health?.now ?? null);
  const breakerOpen = health?.breaker === "open";
  const approvalPaused = Boolean(health?.run?.pause_for_approval && health.approvals_waiting);
  const agentPaused = health?.run?.pause_for_agent === true && !approvalPaused;
  return (
    <header className="sticky top-0 z-30 flex h-14 items-center gap-1.5 border-b border-line bg-canvas/75 px-3 backdrop-blur-xl sm:gap-3 lg:px-6">
      <button
        onClick={onSearch}
        aria-label="Search incidents, entities and actions"
        className="flex h-8 min-w-8 max-w-xs flex-1 items-center justify-center gap-2 rounded-lg bg-raised px-2 text-sm text-faint ring-1 ring-line transition-colors hover:text-dim hover:ring-line-strong sm:px-3"
      >
        <IconSearch size={15} className="shrink-0" />
        <span className="hidden flex-1 truncate text-left sm:block">Search incidents, entities, actions…</span>
        <kbd className="hidden items-center gap-0.5 rounded bg-panel px-1.5 font-mono text-[10px] ring-1 ring-line xl:inline-flex">
          <IconCommand size={11} />K
        </kbd>
      </button>

      <div className="ml-auto flex items-center gap-1.5 sm:gap-2">
        {breakerOpen ? (
          <Badge tone="danger" icon={<IconRobot size={12} />}>
            <span className="sr-only xl:not-sr-only">Agent breaker open · playbooks</span>
          </Badge>
        ) : null}
        {health?.agent_busy ? (
          <Badge
            tone="brand"
            title={agentPaused ? "Agent triaging · Clock paused" : "Agent triaging"}
            icon={agentPaused ? <IconPlayerPause size={12} /> : (
              <motion.span animate={{ rotate: 360 }} transition={{ repeat: Infinity, duration: 2, ease: "linear" }}>
                <IconRobot size={12} />
              </motion.span>
            )}
          >
            <span className="sr-only xl:not-sr-only">Agent triaging</span>
            {agentPaused && <span className="sr-only min-[360px]:not-sr-only"><span className="hidden sm:inline">Clock </span>paused</span>}
          </Badge>
        ) : null}
        {live.mode === "live" && health?.live && (
          <ApprovalInbox paused={approvalPaused} />
        )}

        {live.mode === "replay" ? (
          <div className="flex items-center gap-1.5">
            <Tooltip content={live.playing ? "Pause the replay" : "Play the replay"}>
              <button
                aria-label={live.playing ? "Pause the replay" : "Play the replay"}
                onClick={() => live.setPlaying(!live.playing)}
                className="grid size-8 place-items-center rounded-lg bg-raised text-dim ring-1 ring-line hover:text-ink"
              >
                {live.playing ? <IconPlayerPause size={15} /> : <IconPlayerPlay size={15} />}
              </button>
            </Tooltip>
            <Tooltip content="Restart the replay">
              <button aria-label="Restart the replay" onClick={live.restart} className="grid size-8 place-items-center rounded-lg bg-raised text-dim ring-1 ring-line hover:text-ink">
                <IconRefresh size={15} />
              </button>
            </Tooltip>
            <SpeedPicker id="replay-speed" speed={live.speed} options={[300, 900, 3600]} onChange={live.setSpeed} />
          </div>
        ) : null}

        {live.mode === "live" && health?.speed !== undefined ? (
          <LiveSpeed speed={health.speed} base={Number(health.run?.speed ?? health.speed)} />
        ) : null}

        <div className="flex h-8 shrink-0 items-center gap-1 whitespace-nowrap rounded-lg bg-raised px-2 ring-1 ring-line sm:gap-2 sm:px-3">
          <IconClock size={14} className="hidden text-faint md:block" />
          <span className="font-mono text-xs tabular-nums text-ink">
            <span className="hidden md:inline">{clock && fmtTime(clock, "EEE d MMM")} </span>{fmtTime(clock, "HH:mm")}
          </span>
          <span className="hidden text-[10px] text-faint min-[390px]:inline">UTC</span>
        </div>

        {live.mode === "live" ? (
          <Badge tone={live.connected ? "ok" : "danger"} icon={<Dot tone={live.connected ? "ok" : "danger"} pulse={live.connected} />}>
            <span className="sr-only sm:not-sr-only">{live.connected ? (health?.live ? "Live" : "Recorded run") : "Disconnected"}</span>
          </Badge>
        ) : (
          <Badge tone="info" icon={<IconBroadcast size={12} />}>
            <span className="sr-only min-[420px]:not-sr-only">Replay</span>
          </Badge>
        )}
      </div>
    </header>
  );
}
