#!/usr/bin/env python3
"""
Macro-benchmark plot for capture agents.

Panel 1: Execution overhead (%): grouped bars, one group per activity context
(File / Network / Process), one bar per tool.

Panel 2: Written traces (# events): grouped bars per tool per context, with
stddev error bars and witness-loss labels (red %) above the bars.

The number of monitored syscalls is shown in the tool legend.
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
    ("sysdig", "Sysdig"),
    ("tracee", "Tracee"),
    ("tetragon", "Tetragon"),
    ("auditd", "auditd"),
    ("lttng", "LTTng"),
]
CONTEXTS = [("network", "network"), ("file", "file"), ("process", "process")]

COLORS = {
    "Sysdig": "#d62728",
    "Tracee": "#ff7f0e",
    "Tetragon": "#9467bd",
    "auditd": "#8c564b",
    "LTTng": "#17becf",
}
LOSS_TEXT_COLOR = "#cc0000"

# Number of monitored syscalls per tool. auditd captures the whole x86_64 syscall
# table (auditctl -S all); LTTng records all kernel syscalls it can instrument on
# the VM (`lttng list --kernel --syscall`).
MONITORED = {
    "Sysdig": 159,
    "Tracee": 423,
    "Tetragon": 231,
    "auditd": 362,
    "LTTng": 430,
}

# All tools in this plot are capture agents (no provenance systems).
PROVENANCE = set()


class _LossLegendProxy:
    """Sentinel handle for the legend entry whose 'swatch' is example red % text."""


class _LossTextHandler(HandlerBase):
    def create_artists(self, legend, orig_handle, xdescent, ydescent,
                       width, height, fontsize, trans):
        t = Text(width / 2.0, height / 2.0 - ydescent, "11%",
                 color=LOSS_TEXT_COLOR, fontweight="bold", fontsize=12,
                 ha="center", va="center")
        t.set_transform(trans)
        return [t]


def _count_fmt(x, _pos):
    if x == 0:
        return "0"
    if abs(x) >= 1e6:
        return f"{x / 1e6:g}M"
    if abs(x) >= 1e3:
        return f"{x / 1e3:g}K"
    return f"{x:g}"


def _loss_label(p):
    """Format a witness-loss fraction as a short percentage."""
    pct = p * 100.0
    if pct >= 10:
        # Don't let a sub-100 loss round up to "100%": keep a decimal so a
        # near-total loss (e.g. 99.8%) reads honestly instead of as total loss.
        if pct < 100 and round(pct) >= 100:
            return f"{pct:.1f}%"
        return f"{pct:.0f}%"
    if pct > 0:
        return f"{pct:.1f}%"
    return "0%"


def read_keyed(path, keep=None):
    """Return {(tool, context): row} for a results CSV, or {} if absent.

    ``keep(row)`` optionally filters rows (used to pick the 1x / single-thread
    point of the benchmark.sh CSVs, which sweep slowdown/threads).
    """
    out = {}
    if not path.exists():
        return out
    with open(path) as f:
        for row in csv.DictReader(f):
            if keep and not keep(row):
                continue
            t, c = row.get("tool"), row.get("context")
            if t and c:
                out[(t, c)] = row
    return out


def _default_point(row):
    """benchmark.sh CSVs sweep slowdown/threads; keep the 1x / single-thread point."""
    return row.get("slowdown", "1") == "1" and row.get("threads", "1") == "1"


def main():
    plt.rcParams.update({
        "font.weight": "bold",
        "axes.labelweight": "bold",
        "axes.titleweight": "bold",
        "font.size": 16,
        "axes.labelsize": 16,
        "legend.fontsize": 12,
    })

    # Sysdig/Tracee/Tetragon come from the standalone capture harness CSVs;
    # auditd and LTTng are driven by benchmark.sh, which writes the shared
    # overhead.csv / graph_size.csv — so we pull their rows from there (1x /
    # single-thread point) and map edges->events, witness_observed/groundtruth->
    # witness%. Each tool is taken from whichever source has it (capture_* first).
    cap_oh = read_keyed(RESULTS_DIR / "capture_overhead.csv")
    cap_tr = read_keyed(RESULTS_DIR / "capture_traces.csv")
    bench_oh = read_keyed(RESULTS_DIR / "overhead.csv", _default_point)
    bench_gr = read_keyed(RESULTS_DIR / "graph_size.csv", _default_point)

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
    events = np.zeros((n_sys, n_ctx))
    events_err = np.zeros((n_sys, n_ctx))
    witness_loss = np.zeros((n_sys, n_ctx))
    has_traces = np.zeros((n_sys, n_ctx), dtype=bool)

    for si, sk in enumerate(sys_keys):
        for ci, ck in enumerate(ctx_keys):
            # --- overhead: capture_overhead.csv, else benchmark.sh overhead.csv ---
            orow = cap_oh.get((sk, ck))
            if orow and orow.get("overhead_pct") not in (None, "", "NA"):
                oh[si, ci] = float(orow["overhead_pct"])
                err = orow.get("stdev", "")
                oh_err[si, ci] = float(err) if err not in ("", "NA", None) else 0.0
            else:
                brow = bench_oh.get((sk, ck))
                if brow and brow.get("overhead_pct") not in (None, "", "NA"):
                    oh[si, ci] = float(brow["overhead_pct"])
                    err = brow.get("overhead_stddev_pct", "")
                    oh_err[si, ci] = float(err) if err not in ("", "NA", None) else 0.0

            # --- traces: capture_traces.csv, else benchmark.sh graph_size.csv ---
            trow = cap_tr.get((sk, ck))
            if trow:
                events[si, ci] = float(trow["events"])
                events_err[si, ci] = float(trow["events_stddev"])
                witness_loss[si, ci] = max(
                    0.0, 1.0 - float(trow["witness_pct"]) / 100.0
                )
                has_traces[si, ci] = True
            else:
                grow = bench_gr.get((sk, ck))
                if grow:
                    events[si, ci] = float(grow["edges"])
                    events_err[si, ci] = 0.0  # one capture window, no per-event spread
                    gt = float(grow.get("witness_groundtruth") or 0)
                    obs = float(grow.get("witness_observed") or 0)
                    witness_loss[si, ci] = max(0.0, 1.0 - obs / gt) if gt > 0 else 0.0
                    has_traces[si, ci] = True

    fig, axes = plt.subplots(1, 2, figsize=(17, 4.6))
    ax_oh, ax_tr = axes[0], axes[1]

    # --- Panel 1: execution overhead ---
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
    ax_oh.margins(y=0.49)

    # Tool legend with monitored-syscalls count.
    tool_handles, tool_labels_leg = [], []
    for sl in sys_labels:
        is_prov = sl in PROVENANCE
        tool_handles.append(Patch(
            facecolor=COLORS[sl], edgecolor="black",
            hatch="//" if is_prov else None,
        ))
        kind = "provenance" if is_prov else "capture"
        tool_labels_leg.append(f"{sl} — {MONITORED[sl]} syscalls ({kind})")
    ax_oh.legend(
        tool_handles, tool_labels_leg, loc="upper right",
    )

    # --- Panel 2: written traces (# events) ---
    for si, sl in enumerate(sys_labels):
        offset = (si - (n_sys - 1) / 2) * bar_w
        positions = x + offset
        w = bar_w * 0.9
        is_prov = sl in PROVENANCE
        ax_tr.bar(
            positions, events[si], w,
            yerr=events_err[si], capsize=3, ecolor="black",
            color=COLORS[sl], edgecolor="black", linewidth=0.5,
            hatch="//" if is_prov else None,
            zorder=3,
        )
        # Red witness-loss label above each bar.
        for ci in range(n_ctx):
            if not has_traces[si, ci]:
                continue
            ax_tr.annotate(
                _loss_label(witness_loss[si, ci]),
                (positions[ci], events[si, ci] + events_err[si, ci]),
                textcoords="offset points",
                xytext=(0, 3), ha="center", va="bottom", rotation=90,
                color=LOSS_TEXT_COLOR, fontsize=11, fontweight="bold", zorder=4,
            )
    ax_tr.set_xticks(x)
    ax_tr.set_xticklabels(ctx_labels, fontstyle="italic")
    ax_tr.set_ylabel("Written traces (#)")
    ax_tr.yaxis.set_major_formatter(FuncFormatter(_count_fmt))
    ax_tr.grid(axis="y", alpha=0.3, zorder=0)
    ax_tr.margins(y=0.18)

    loss_proxy = _LossLegendProxy()
    part_handles = [
        loss_proxy,
    ]
    part_labels = ["Est. log loss"]
    ax_tr.legend(
        handles=part_handles, labels=part_labels, loc="upper left",
        handler_map={loss_proxy: _LossTextHandler()},
    )

    fig.tight_layout()
    out = RESULTS_DIR / "macro_benchmark_capture.pdf"
    fig.savefig(out, dpi=300, bbox_inches="tight")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
