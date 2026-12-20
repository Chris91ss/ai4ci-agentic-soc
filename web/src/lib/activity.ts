import type { Stream, TimelineEvent } from "./types";

// Ignore capture metadata and ephemeral IDs, not outcomes, commands, identity or direction.
// Small heartbeats vary by a few bytes. Keep large transfers distinct, even on the same route.
function signature(event: TimelineEvent) {
  const fields = Object.keys(event).sort();
  return JSON.stringify(fields.flatMap((key) => {
    if (["event_id", "event_time", "ingest_time"].includes(key)) return [];
    if (event.stream === "process" && (key === "pid" || key === "ppid")) return [];
    if (event.stream === "flow") {
      if (["src_port", "duration_ms", "packets_in", "packets_out"].includes(key)) return [];
      if ((key === "bytes_in" || key === "bytes_out") && Number(event[key]) > 0 && Number(event[key]) <= 4096) return [[key, "small"]];
    }
    return [[key, event[key]]];
  }));
}

export function groupActivity(events: TimelineEvent[]) {
  const groups: TimelineEvent[][] = [];
  let previous: string | undefined;
  for (const event of events) {
    const key = signature(event);
    if (key !== previous) groups.push([]);
    groups[groups.length - 1].push(event);
    previous = key;
  }
  return groups;
}

/** Use the selected window, including its quiet periods, and the original events, not groups. */
export function activityBins(events: TimelineEvent[], start: number, end: number) {
  const width = (end - start) / 24;
  const bins = Array.from({ length: 24 }, (_, i) => ({
    start: new Date(start + i * width).toISOString(),
    end: new Date(start + (i + 1) * width).toISOString(),
    events: [] as TimelineEvent[],
    counts: { signin: 0, flow: 0, process: 0 } satisfies Record<Stream, number>,
  }));
  for (const event of events) {
    const bin = bins[Math.floor((Date.parse(event.event_time) - start) / width)];
    if (bin) {
      bin.events.push(event);
      bin.counts[event.stream]++;
    }
  }
  return bins;
}
