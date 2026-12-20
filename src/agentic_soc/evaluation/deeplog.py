"""DeepLog-style LSTM compared with M3 (Du et al., CCS 2017).

DeepLog learns which log key usually comes next and flags an entry whose key is not among the g
likeliest. Here a key is a process launch, parent -> child, and a sequence is the launches on one
host in time order. The LSTM learns from the benign history week, the same launches M3 counts. A
key it never saw there is unknown, and DeepLog always flags it.

A host window is scored from its launches, each distinct key once, in one of two ways:

- launches outside the top g, the paper's rule;
- excess surprisal, -log2 of the LSTM's probability above a floor, the sum M3 makes with its own
  probability.

DeepLog does not know the host's peer group, which M3 uses, so a second LSTM also gets it. Each
rule's parameter is chosen on the validation week and its threshold set at M3's false positive rate
on the benign validation windows, as in the M3 ablation. The test weeks only report the result.

Torch is in the optional ``deeplog`` dependency group and is imported only when a model is trained.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.metrics import average_precision_score

from agentic_soc.detectors.m3 import DEFAULT_FPR, window_raw
from agentic_soc.detectors.registry import ModelRegistry
from agentic_soc.detectors.training import _m3_windows, labels_of, load_splits
from agentic_soc.etl import duck
from agentic_soc.etl.lake import Lake
from agentic_soc.etl.training import load_features
from agentic_soc.evaluation.metrics import parse_time
from agentic_soc.evaluation.model_level import test_truths, window_metrics
from agentic_soc.features.extract import host_class_of

PAD, UNKNOWN = 0, 1
HISTORY = 10  # launches before the one predicted, h in the paper
EMBED, HIDDEN, LAYERS, PEER_EMBED = 32, 64, 2, 8  # the paper: two layers of 64 units
BATCH = 512
LEARNING_RATE = 1e-3
TOP_G = (1, 3, 5, 9, 15, 25, 40, 60, 80, 100)
FLOORS = (2.0, 4.0, 6.0, 8.0, 10.0, 12.0, 14.0)


@dataclass
class Launches:
    """The launches of some runs, host by host in time order, as LSTM inputs."""

    event_ids: list[str]
    inputs: np.ndarray  # (n, HISTORY) keys of the launches before on the same host, PAD-filled
    keys: np.ndarray  # (n,) key of each launch
    peers: np.ndarray  # (n,) peer group of each launch's host (0 if unknown)


def key_of(parent: str | None, child: str | None) -> str:
    return f"{parent} -> {child}"


def inputs_for(blocks: Sequence[np.ndarray]) -> np.ndarray:
    """For each launch, the keys of the HISTORY launches before it in its own block (one host
    in one run), PAD where the block has fewer."""
    out = []
    for block in blocks:
        padded = np.concatenate([np.full(HISTORY, PAD, dtype=np.int64), block.astype(np.int64)])
        out.append(padded[np.arange(len(block))[:, None] + np.arange(HISTORY)[None, :]])
    return np.concatenate(out) if out else np.zeros((0, HISTORY), dtype=np.int64)


def read_launches(
    con: Any,
    runs: list[str],
    vocabulary: dict[str, int],
    classes: dict[str, str],
    peer_ids: dict[str, int],
) -> Launches:
    placeholders = ", ".join("?" for _ in runs)
    table = duck.arrow(
        con,
        "SELECT run, host_id, event_id, parent_name, process_name FROM process "
        f"WHERE run IN ({placeholders}) AND host_id IS NOT NULL "
        "ORDER BY run, host_id, event_time, event_id",
        list(runs),
    )
    runs_col, hosts = table.column("run").to_pylist(), table.column("host_id").to_pylist()
    keys = np.array(
        [
            vocabulary.get(key_of(p, c), UNKNOWN)
            for p, c in zip(
                table.column("parent_name").to_pylist(),
                table.column("process_name").to_pylist(),
                strict=True,
            )
        ],
        dtype=np.int64,
    )
    starts = [i for i in range(len(hosts)) if i == 0 or (runs_col[i], hosts[i]) != (runs_col[i - 1], hosts[i - 1])]  # fmt: skip
    blocks = [keys[a:b] for a, b in zip(starts, [*starts[1:], len(keys)], strict=True)]
    peers = np.array([peer_ids.get(classes.get(h, "unknown"), 0) for h in hosts], dtype=np.int64)
    return Launches(table.column("event_id").to_pylist(), inputs_for(blocks), keys, peers)


def _torch() -> Any:
    import torch

    # LightGBM (M2) has already loaded its own OpenMP runtime into this process. On macOS a
    # second runtime crashes as soon as torch starts worker threads, and this LSTM is small.
    torch.set_num_threads(1)
    return torch


def _network(vocabulary: int, peers: int) -> Any:
    import torch
    from torch import nn

    class DeepLog(nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.embed = nn.Embedding(vocabulary, EMBED, padding_idx=PAD)
            self.peer = nn.Embedding(peers, PEER_EMBED) if peers else None
            width = EMBED + (PEER_EMBED if peers else 0)
            self.lstm = nn.LSTM(width, HIDDEN, num_layers=LAYERS, batch_first=True)
            self.out = nn.Linear(HIDDEN, vocabulary)

        def forward(self, keys: torch.Tensor, peer: torch.Tensor) -> torch.Tensor:
            x = self.embed(keys)
            if self.peer is not None:
                group = self.peer(peer)[:, None, :].expand(-1, keys.shape[1], -1)
                x = torch.cat([x, group], dim=-1)
            output, _ = self.lstm(x)
            return self.out(output[:, -1])

    return DeepLog()


def train(
    launches: Launches,
    vocabulary: int,
    peers: int = 0,
    epochs: int = 8,
    seed: int = 0,
    learning_rate: float = LEARNING_RATE,
) -> tuple[Any, dict[str, Any]]:
    """Next-key prediction with cross-entropy, as in the paper. ``peers`` > 0 adds the host's
    peer group to every step's input."""
    torch = _torch()
    torch.manual_seed(seed)
    net = _network(vocabulary, peers)
    optimiser = torch.optim.Adam(net.parameters(), lr=learning_rate)
    inputs, keys = torch.from_numpy(launches.inputs), torch.from_numpy(launches.keys)
    groups = torch.from_numpy(launches.peers)
    rng = np.random.default_rng(seed)
    losses, started = [], time.perf_counter()
    net.train()
    for _ in range(epochs):
        order, total = torch.from_numpy(rng.permutation(len(keys))), 0.0
        for start in range(0, len(keys), BATCH):
            batch = order[start : start + BATCH]
            loss = torch.nn.functional.cross_entropy(net(inputs[batch], groups[batch]), keys[batch])
            optimiser.zero_grad()
            loss.backward()
            optimiser.step()
            total += loss.item() * len(batch)
        losses.append(round(total / max(1, len(keys)), 4))
    stats = {
        "parameters": sum(p.numel() for p in net.parameters()),
        "seconds": round(time.perf_counter() - started, 1),
        "loss": losses,
    }
    return net, stats


def score(net: Any, launches: Launches) -> tuple[np.ndarray, np.ndarray]:
    """Surprisal in bits and rank (1 = the likeliest next key) of each launch."""
    torch = _torch()
    net.eval()
    bits, ranks = [], []
    with torch.no_grad():
        for start in range(0, len(launches.keys), 8192):
            part = slice(start, start + 8192)
            logits = net(
                torch.from_numpy(launches.inputs[part]), torch.from_numpy(launches.peers[part])
            )
            logp = torch.log_softmax(logits, dim=-1)
            logp[:, PAD] = -math.inf  # never a next launch
            actual = logp.gather(1, torch.from_numpy(launches.keys[part])[:, None])
            bits.append((-actual[:, 0] / math.log(2)).numpy())
            ranks.append((logp > actual).sum(dim=1).numpy() + 1)
    if not bits:
        return np.zeros(0), np.zeros(0, dtype=np.int64)
    return np.concatenate(bits), np.concatenate(ranks)


def per_window(
    event_ids: list[list[str]], launches: Launches, bits: np.ndarray, ranks: np.ndarray
) -> list[np.ndarray]:
    """For each window, the highest surprisal and rank of each distinct key among its launches."""
    position = {e: i for i, e in enumerate(launches.event_ids)}
    out = []
    for ids in event_ids:
        best: dict[int, tuple[float, int]] = {}
        for e in ids:
            i = position.get(e)
            if i is None:
                continue
            k = int(launches.keys[i])
            b, r = best.get(k, (0.0, 0))
            best[k] = (max(b, float(bits[i])), max(r, int(ranks[i])))
        out.append(np.array(list(best.values()), dtype=float).reshape(-1, 2))
    return out


def misses(windows: list[np.ndarray], g: float) -> np.ndarray:
    """DeepLog's rule: launches whose key is not among the g likeliest next keys."""
    return np.array([float((w[:, 1] > g).sum()) for w in windows])


def excess(windows: list[np.ndarray], floor: float) -> np.ndarray:
    """M3's sum, with the LSTM's probability: surprisal above a floor, in bits."""
    return np.array([float(np.maximum(w[:, 0] - floor, 0.0).sum()) for w in windows])


def threshold_at(benign: np.ndarray, fpr: float = DEFAULT_FPR) -> float:
    """The (1 - fpr) quantile of the benign scores. If it is 0, any positive score alerts."""
    cut = float(np.quantile(benign, 1 - fpr))
    return cut if cut > 0 else float(np.nextafter(0.0, 1.0))


def first_alert_min(
    alerts: np.ndarray, table: Any, truths: dict[str, Any]
) -> dict[str, float | None]:
    """Minutes from the start of each test week's campaign to its first alerting attack window."""
    y, runs = labels_of(table), table.column("run").to_pylist()
    ends = table.column("window_end").to_pylist()
    out: dict[str, float | None] = {}
    for run, truth in truths.items():
        times = [parse_time(t) for t in truth["campaign"].get("stage_times", {}).values()]
        began = min((t for t in times if t is not None), default=None)
        hits = [parse_time(ends[i]) for i in np.where(alerts & y)[0] if runs[i] == run]
        out[run] = round((min(hits) - began).total_seconds() / 60, 1) if hits and began else None  # type: ignore[operator]
    return out


@dataclass
class Split:
    table: Any
    y: np.ndarray
    m3: np.ndarray
    plain: list[np.ndarray]
    peer: list[np.ndarray]


Family = tuple[str, str, Sequence[float], Callable[[Split, float], np.ndarray]]

# (name, parameter, values tried on the validation week, score)
FAMILIES: list[Family] = [
    ("M3: launch rarity in the peer group (in use)", "", [0.0], lambda s, v: s.m3),
    ("DeepLog: launches outside the top g", "g", TOP_G, lambda s, g: misses(s.plain, g)),
    ("DeepLog: excess surprisal", "floor (bits)", FLOORS, lambda s, f: excess(s.plain, f)),
    ("DeepLog with the peer group: launches outside the top g", "g", TOP_G, lambda s, g: misses(s.peer, g)),
    ("DeepLog with the peer group: excess surprisal", "floor (bits)", FLOORS, lambda s, f: excess(s.peer, f)),
]  # fmt: skip


def _variants(val: Split, test: Split, truths: dict[str, Any], days: float) -> list[dict[str, Any]]:
    variants = []
    for name, parameter, values, fn in FAMILIES:
        grid = {v: float(average_precision_score(val.y, fn(val, v))) for v in values}
        value = max(values, key=lambda v: (round(grid[v], 4), -v))
        val_scores = fn(val, value)
        threshold = threshold_at(val_scores[~val.y])
        test_scores = fn(test, value)
        variants.append({
            "name": name,
            "parameter": f"{parameter} {value:g}" if parameter else "",
            "validation_pr_auc": round(grid[value], 4),
            "validation_false_positives": int(((val_scores >= threshold) & ~val.y).sum()),
            "test": window_metrics(test_scores, test.y, threshold, test.table, truths, days),
            "first_alert_min": first_alert_min(test_scores >= threshold, test.table, truths),
        })  # fmt: skip
    return variants


def evaluate_deeplog(
    features_root: Path,
    models_root: Path,
    lake_root: Path,
    epochs: int = 10,
    seeds: Sequence[int] = (0, 1, 2),
) -> dict[str, Any]:
    """The table of the first seed, with each variant's result under every seed."""
    root = Path(features_root)
    splits = load_splits(root)
    history = splits["history"][0]
    inventory = Lake(lake_root).inventory(history)
    classes = {host: host_class_of(inventory, host) for host in inventory.hosts}
    peer_ids = {c: i + 1 for i, c in enumerate(sorted(set(classes.values())))}
    con = duck.connect(lake_root)
    counts = duck.rows(
        con,
        "SELECT parent_name, process_name, count(*) AS n FROM process "
        "WHERE run = ? AND host_id IS NOT NULL GROUP BY ALL ORDER BY n DESC, parent_name, process_name",
        [history],
    )
    vocabulary = {key_of(r["parent_name"], r["process_name"]): i + 2 for i, r in enumerate(counts)}
    size = len(vocabulary) + 2
    history_launches = read_launches(con, [history], vocabulary, classes, peer_ids)
    launches = {
        name: read_launches(con, splits[name], vocabulary, classes, peer_ids)
        for name in ("validation", "test")
    }
    malicious = {
        r["event_id"]
        for r in duck.rows(
            con,
            "SELECT event_id FROM labels WHERE malicious AND stream = 'process' AND run IN "
            f"({', '.join('?' for _ in splits['validation'] + splits['test'])})",
            splits["validation"] + splits["test"],
        )
    }
    con.close()
    unknown = {
        name: [e for e, k in zip(found.event_ids, found.keys, strict=True) if k == UNKNOWN]
        for name, found in launches.items()
    }

    m3 = ModelRegistry(models_root).load("M3").model  # type: ignore[attr-defined]
    tables = {name: load_features(root, splits[name], "M3") for name in launches}
    event_ids = {name: table.column("event_ids").to_pylist() for name, table in tables.items()}
    m3_scores = {
        name: np.array([window_raw(m3, c, pairs)[0] for c, pairs in _m3_windows(table)])
        for name, table in tables.items()
    }
    truths, days = test_truths(lake_root, splits["test"])
    runs, training, predicted = [], {}, {}
    for seed in seeds:
        nets, training[str(seed)] = {}, {}
        for model, groups in (("plain", 0), ("peer", len(peer_ids) + 1)):
            nets[model], training[str(seed)][model] = train(
                history_launches, size, groups, epochs, seed
            )
        data = {}
        for name, table in tables.items():
            scored = {model: score(net, launches[name]) for model, net in nets.items()}
            if name == "test" and not predicted:
                predicted = {
                    model: {
                        "top_1": round(float((r == 1).mean()), 4),
                        "top_9": round(float((r <= 9).mean()), 4),
                    }
                    for model, (_, r) in scored.items()
                }
            data[name] = Split(
                table=table,
                y=labels_of(table),
                m3=m3_scores[name],
                plain=per_window(event_ids[name], launches[name], *scored["plain"]),
                peer=per_window(event_ids[name], launches[name], *scored["peer"]),
            )
        runs.append(_variants(data["validation"], data["test"], truths, days))
    variants = runs[0]
    for i, variant in enumerate(variants):
        variant["seeds"] = [
            {
                "seed": seed,
                "parameter": run[i]["parameter"],
                "validation_pr_auc": run[i]["validation_pr_auc"],
                "test_pr_auc": run[i]["test"]["pr_auc"],
                "recall_at_threshold": run[i]["test"]["recall_at_threshold"],
                "false_positives_per_day": run[i]["test"]["false_positives_per_day"],
            }
            for seed, run in zip(seeds, runs, strict=True)
        ]
    y_val, y_test = labels_of(tables["validation"]), labels_of(tables["test"])
    return {
        "validation_runs": splits["validation"],
        "test_runs": splits["test"],
        "positives": {"validation": int(y_val.sum()), "test": int(y_test.sum())},
        "training": {
            "run": history,
            "launches": len(history_launches.keys),
            "keys": len(vocabulary),
            "peer_groups": len(peer_ids),
            "history": HISTORY,
            "layers": LAYERS,
            "hidden": HIDDEN,
            "epochs": epochs,
            "seeds": list(seeds),
            "models": training,
        },
        "unknown_launches": {
            name: {"launches": len(ids), "attack": sum(e in malicious for e in ids)}
            for name, ids in unknown.items()
        },
        "next_launch_predicted": predicted,
        "variants": variants,
    }
