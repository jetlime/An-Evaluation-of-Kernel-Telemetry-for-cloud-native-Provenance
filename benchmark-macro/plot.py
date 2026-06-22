#!/usr/bin/env python3
"""
Panel 1: Execution overhead (%): grouped bars, one group per activity context
(File / Network / Process), one bar per tool, with stddev error bars

Panel 2: Provenance graph size: grouped stacked bars (one stack per tool per
context) showing nodes (plain) and edges (hatched)

The number of kernel interfaces each tool instruments is folded into the tool
legend: the count follows the tool name and the swatch is hatched for
system-call-based tools (eAudit, SPADE) versus LSM-hook-based tools.
"""

import csv
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
from matplotlib.legend_handler import HandlerBase
from matplotlib.patches import Patch
from matplotlib.text import Text
from matplotlib.ticker import FuncFormatter

RESULTS_DIR = Path(__file__).parent / "results"

SYSTEMS = [
    ("camflow", "CamFlow"),
    ("conprov", "ConProv"),
    ("provbpf", "ProvBPF"),
    ("eaudit", "eAudit"),
    ("spade", "SPADE"),
]
CONTEXTS = [("file", "file"), ("network", "network"), ("process", "process")]

COLORS = {
    "CamFlow": "#1f77b4",
    "ConProv": "#d62728",
    "ProvBPF": "#ff7f0e",
    "eAudit": "#2ca02c",
    "SPADE": "#9467bd",
}
LOSS_TEXT_COLOR = "#cc0000"


class _LossLegendProxy:
    """Sentinel handle for the legend entry whose 'swatch' is example red % text."""
class _LossTextHandler(HandlerBase):
    def create_artists(self, legend, orig_handle, xdescent, ydescent,
                        width, height, fontsize, trans):
        t = Text(width / 2.0, height / 2.0 - ydescent, "11%",
                 color=LOSS_TEXT_COLOR, fontweight="bold", fontsize=fontsize,
                 ha="center", va="center")
        t.set_transform(trans)
        return [t]

# Number of kernel interfaces each tool instruments. (auditd and LTTng are
# whole-system syscall capture agents — they live in the capture-agents figure,
# plot_capture.py, not here.)
MONITORED = {
    "CamFlow": 61,
    "ConProv": 9,
    "ProvBPF": 35,
    "eAudit": 81,
    "SPADE": 57,
}

# Tools whose interfaces are system calls rather than LSM hooks (hatched bars).
SYSCALL_BASED = {"eAudit", "SPADE"}

# Tools that emit only edges (an audit event stream), not a node/edge graph, so
# their "nodes" count is not meaningful and is omitted from the graph-size bars.
EDGES_ONLY = {"eAudit"}

def _count_fmt(x, _pos):
    if x == 0:
        return "0"
    if abs(x) >= 1e6:
        return f"{x / 1e6:g}M"
    if abs(x) >= 1e3:
        return f"{x / 1e3:g}K"
    return f"{x:g}"


def _loss_label(p):
    """Format a log-loss fraction p as a short percentage for the above-bar label."""
    pct = p * 100.0
    if pct >= 10:
        return f"{pct:.0f}%"
    if pct > 0:
        return f"{pct:.1f}%"
    return "0%"


def estimate_loss_fraction(observed, groundtruth):
    """Log-loss fraction p = max(0, 1 - observed / groundtruth).
    """
    if groundtruth <= 0:
        return 0.0
    return max(0.0, 1.0 - observed / groundtruth)


def read_csv(path, slowdown="1", threads="1"):
    """Return {(tool, context): row} for a results CSV, or {} if absent.
    """
    out = {}
    if not path.exists():
        print(f"Warning: {path} not found.")
        return out
    with open(path) as f:
        for row in csv.DictReader(f):
            if row.get("slowdown", "1") != slowdown:
                continue
            if row.get("threads", "1") != threads:
                continue
            out[(row["tool"], row["context"])] = row
    return out


def main():
    plt.rcParams.update({
        "font.weight": "bold",
        "axes.labelweight": "bold",
        "axes.titleweight": "bold",
        "font.size": 16,
        "axes.labelsize": 16,
        "legend.fontsize": 12,
    })

    overhead = read_csv(RESULTS_DIR / "overhead.csv")
    graph = read_csv(RESULTS_DIR / "graph_size.csv")

    sys_keys = [s[0] for s in SYSTEMS]
    sys_labels = [s[1] for s in SYSTEMS]
    ctx_keys = [c[0] for c in CONTEXTS]
    ctx_labels = [c[1] for c in CONTEXTS]

    n_sys = len(sys_keys)
    n_ctx = len(ctx_keys)
    bar_w = 0.8 / n_sys
    x = np.arange(n_ctx)

    # --- Gather matrices (rows = systems, cols = contexts) ---
    oh = np.full((n_sys, n_ctx), np.nan)
    oh_err = np.full((n_sys, n_ctx), np.nan)
    nodes = np.zeros((n_sys, n_ctx))
    edges = np.zeros((n_sys, n_ctx))
    loss_frac = np.zeros((n_sys, n_ctx))
    has_graph = np.zeros((n_sys, n_ctx), dtype=bool)

    for si, sk in enumerate(sys_keys):
        for ci, ck in enumerate(ctx_keys):
            orow = overhead.get((sk, ck))
            if orow and orow["overhead_pct"] not in ("", "NA"):
                oh[si, ci] = float(orow["overhead_pct"])
                err = orow.get("overhead_stddev_pct", "NA")
                oh_err[si, ci] = float(err) if err not in ("", "NA") else 0.0
            grow = graph.get((sk, ck))
            if grow:
                # eAudit emits only an edge stream; ignore its node count.
                n = 0.0 if sys_labels[si] in EDGES_ONLY else float(grow["nodes"])
                e = float(grow["edges"])
                # Estimate the log loss from the raw witness counts recorded by
                # benchmark.sh (it no longer computes the fraction itself).
                p = estimate_loss_fraction(
                    float(grow["witness_observed"]),
                    float(grow["witness_groundtruth"]),
                )
                nodes[si, ci] = n
                edges[si, ci] = e
                loss_frac[si, ci] = p
                has_graph[si, ci] = True

    # Two panels: overhead and graph size. The per-tool monitored-interface
    # count is folded into the tool legend rather than given its own panel.
    fig, axes = plt.subplots(1, 2, figsize=(17, 4.6))
    ax_oh, ax_gs = axes[0], axes[1]

    # Panel 1: execution overhead
    for si, sl in enumerate(sys_labels):
        offset = (si - (n_sys - 1) / 2) * bar_w
        ax_oh.bar(
            x + offset, oh[si], bar_w * 0.9,
            yerr=oh_err[si], capsize=3, ecolor="black",
            color=COLORS[sl], edgecolor="black", linewidth=0.5,
            label=sl, zorder=3,
        )
    ax_oh.set_xticks(x)
    ax_oh.set_xticklabels(ctx_labels, fontstyle="italic")
    ax_oh.set_ylabel("Performance overhead (%)")
    ax_oh.grid(axis="y", alpha=0.3, zorder=0)

    # Tool legend doubles as the monitored-interfaces key: the count follows the
    # name and the swatch is hatched for system-call-based tools (vs LSM hooks).
    tool_handles, tool_labels_leg = [], []
    for sl in sys_labels:
        is_syscall = sl in SYSCALL_BASED
        tool_handles.append(Patch(
            facecolor=COLORS[sl], edgecolor="black",
            hatch="//" if is_syscall else None,
        ))
        tool_labels_leg.append(
            f"{sl} — {MONITORED[sl]} ({'syscall' if is_syscall else 'LSM'})"
        )
    ax_oh.legend(
        tool_handles, tool_labels_leg, loc="upper right")

    # Panel 2: provenance graph size (stacked nodes + edges)
    for si, sl in enumerate(sys_labels):
        offset = (si - (n_sys - 1) / 2) * bar_w
        positions = x + offset
        w = bar_w * 0.9
        color = COLORS[sl]
        ax_gs.bar(positions, nodes[si], w, color=color, edgecolor="black",
                  linewidth=0.5, zorder=3)
        ax_gs.bar(positions, edges[si], w, bottom=nodes[si], color=color,
                  hatch="//", edgecolor="black", linewidth=0.5, zorder=3)
        # Red estimated-log-loss label above each bar that has graph data.
        for ci in range(n_ctx):
            if not has_graph[si, ci]:
                continue
            total = nodes[si, ci] + edges[si, ci]
            ax_gs.annotate(
                _loss_label(loss_frac[si, ci]),
                (positions[ci], total), textcoords="offset points",
                xytext=(0, 3), ha="center", va="bottom", rotation=90,
                color=LOSS_TEXT_COLOR, fontsize=12, fontweight="bold", zorder=4,
            )
    ax_gs.set_xticks(x)
    ax_gs.set_xticklabels(ctx_labels, fontstyle="italic")
    ax_gs.set_ylabel("Provenance Graph Size (#)")
    ax_gs.yaxis.set_major_formatter(FuncFormatter(_count_fmt))
    ax_gs.grid(axis="y", alpha=0.3, zorder=0)
    # Headroom above the tallest bar for the vertical red loss labels.
    ax_gs.margins(y=0.18)

    color_handles = [
        Patch(facecolor=COLORS[sl], edgecolor="black", label=sl)
        for sl in sys_labels
    ]
    loss_proxy = _LossLegendProxy()
    part_handles = [
        Patch(facecolor="white", edgecolor="black", label="Nodes"),
        Patch(facecolor="white", edgecolor="black", hatch="//", label="Edges"),
        # Handle is example red "11%" text (see _LossTextHandler), matching the
        # red loss labels drawn above the bars.
        loss_proxy,
    ]
    part_labels = ["Nodes", "Edges", "Est. log loss"]
    # Place the "Graph element" legend immediately to the right of the Tool
    # legend, both anchored at the upper left.
    fig.canvas.draw()
    ax_gs.legend(
        handles=part_handles, labels=part_labels,         loc="upper left", 
        handler_map={loss_proxy: _LossTextHandler()},
    )

    fig.tight_layout()
    out = RESULTS_DIR / f"macro_benchmark.pdf"
    fig.savefig(out, dpi=300, bbox_inches="tight")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
