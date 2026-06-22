"""Plot the filtering-location benchmark in the style of the program-type plot
(benchmark-program-type/benchmark_plot.py).

Layout: bars are grouped by WORKLOAD (activity context) on the x-axis. Within
each workload they are sub-grouped by FILTERING METHOD (pre / in / post), and
within each sub-group one bar per PROGRAM TYPE. Program type is encoded by the
SAME colours as the program-type figure (tab10, in the order tracing, kprobe,
tracepoint, lsm), and every bar is hatched, since the whole experiment sits at
the LSM tracing location. On top of each bar, in red, are the eBPF execution
count and the number of written traces per workload run (k = thousands): ~50k
executions for pre (it filters before the program runs) vs. ~100k for in/post.

Reads benchmark_results.csv written by benchmark.py.
"""
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns

df = pd.read_csv("benchmark_results.csv")

# Workloads on the x-axis, in the paper's order; filtering methods and the
# program-type order within each sub-group.
CONTEXT_ORDER = ["network", "file", "process"]
FILTERS = ["pre", "in", "post"]
PROBE_ORDER = ["tracing", "kprobe", "lsm"]
PROBE_LABEL = {"tracing": "tracing", "kprobe": "kprobe", "lsm": "LSM"}

contexts = [c for c in CONTEXT_ORDER if c in set(df["context"])]
contexts += [c for c in df["context"].unique() if c not in contexts]

# Same colours as the program-type figure: tab10 assigned over the full probe
# order so e.g. LSM keeps its colour whether or not tracepoint is present.
_full_order = ["tracing", "kprobe", "tracepoint", "lsm"]
palette = sns.color_palette("tab10", n_colors=len(_full_order))
color_map = dict(zip(_full_order, palette))

# Index the measurements for quick lookup.
by_key = {(r["context"], r["filter_location"], r["probe_type"]): r
          for _, r in df.iterrows()}


def fmt_k(value):
    if value is None or (isinstance(value, float) and np.isnan(value)):
        return None
    return f"{round(value / 1000)}k"


def draw_brace(ax, xspan, y, height, text):
    """Draw a horizontal curly brace (opening downward) spanning xspan at data
    height y, with `text` centred above it. The brace groups the bars of one
    filtering method, which share the same execution/written-trace counts."""
    xmin, xmax = xspan
    xax_span = ax.get_xlim()[1] - ax.get_xlim()[0]
    resolution = max(int(abs(xmax - xmin) / xax_span * 100) * 2 + 1, 41)
    beta = 600.0 / xax_span
    xx = np.linspace(xmin, xmax, resolution)
    half = xx[:resolution // 2 + 1]
    y_half = (1 / (1. + np.exp(-beta * (half - half[0])))
              + 1 / (1. + np.exp(-beta * (half - half[-1]))))
    curve = np.concatenate((y_half, y_half[-2::-1]))
    curve = (curve - curve.min()) / (curve.max() - curve.min())  # -> [0, 1]
    ax.plot(xx, y + height * curve, color="black", lw=1.2, clip_on=False)
    ax.text((xmin + xmax) / 2, y + height * 1.15, text, ha="center",
            va="bottom", color="red", fontsize=12, fontweight="bold")


sns.set_theme(style="whitegrid", font_scale=1.2)
plt.rcParams.update({"font.weight": "bold", "axes.labelweight": "bold",
                     "axes.titleweight": "bold"})
fig, ax = plt.subplots(figsize=(13, 6.5))

BAR_W = 0.9          # bar width in slot units
GROUP_GAP = 0.6      # gap between filtering-method sub-groups
WORKLOAD_GAP = 1.6   # gap between workloads

x = 0.0
workload_centers, cluster_marks, groups = [], [], []
for ctx in contexts:
    ctx_start = x
    for filt in FILTERS:
        progs = [p for p in PROBE_ORDER if (ctx, filt, p) in by_key]
        if not progs:
            continue
        group_start = x
        tops, execs, traces = [], [], []
        for prog in progs:
            row = by_key[(ctx, filt, prog)]
            value = row["overhead_percent"]
            value = 0.0 if pd.isna(value) else value
            std = 0.0 if pd.isna(row["std"]) else row["std"]
            ax.bar(x, value, BAR_W, color=color_map[prog], hatch="//",
                   edgecolor="black", linewidth=0.5, yerr=std, capsize=3,
                   ecolor="black", error_kw={"elinewidth": 1})
            tops.append(value + std)
            execs.append(row.get("bpf_run_cnt"))
            traces.append(row.get("written_traces"))
            x += BAR_W
        center = (group_start + x - BAR_W) / 2
        cluster_marks.append((center, filt))
        # One brace per filtering method: its program types share the same
        # execution and written-trace counts (pre 50k/50k, in 100k/50k, post
        # 100k/100k), so the count is annotated once over the whole sub-group.
        label = "/".join(s for s in (fmt_k(np.nanmedian(execs)),
                                     fmt_k(np.nanmedian(traces))) if s)
        groups.append({"xspan": (group_start - BAR_W / 2, x - BAR_W / 2),
                       "top": max(tops), "label": label})
        x += GROUP_GAP
    x -= GROUP_GAP
    workload_centers.append(((ctx_start + x - BAR_W) / 2, ctx))
    x += WORKLOAD_GAP

# Lower-level x ticks: the filtering method under each sub-group.
ax.set_xticks([c for c, _ in cluster_marks])
ax.set_xticklabels([f"$\\it{{{f}}}$" for _, f in cluster_marks], fontsize=10)
ax.tick_params(axis="x", length=0)
ax.set_xlim(-BAR_W, x - WORKLOAD_GAP)
ax.axhline(0, color="black", linewidth=0.8)

# Headroom for the braces + their red labels, then draw them once xlim is set
# (draw_brace scales the brace width by the current x-range).
y_top = max(g["top"] for g in groups)
ax.set_ylim(top=y_top * 1.28)
brace_h = y_top * 0.045
for g in groups:
    if g["label"]:
        draw_brace(ax, g["xspan"], g["top"] + y_top * 0.05, brace_h, g["label"])

# Upper-level labels: the workload, spanning its three sub-groups (the lower
# tick labels already name the filtering method, so no x-axis title is needed).
for center, ctx in workload_centers:
    ax.text(center, -0.14, f"$\\it{{{ctx}}}$", transform=ax.get_xaxis_transform(),
            ha="center", va="top", fontsize=14, fontweight="bold")
ax.set_ylabel("Overhead (%)")

# Legends: program-type colours, the LSM-tracing-location hatch, and the red
# annotation key (mirrors the program-type figure's three-legend stack).
present_probes = [p for p in PROBE_ORDER if p in set(df["probe_type"])]
color_handles = [mpatches.Patch(facecolor=color_map[p], edgecolor="black",
                                hatch="//", label=PROBE_LABEL[p])
                 for p in present_probes]
legend_color = ax.legend(handles=color_handles, title="Program type",
                         loc="upper right", bbox_to_anchor=(1, 0.98))
ax.add_artist(legend_color)
red_handle = plt.Line2D([], [], color="red", marker="$N$", linestyle="None",
                        markersize=14,
                        label="eBPF executions / written\ntraces per run "
                              "(k = thousands)")
legend_red = ax.legend(handles=[red_handle], loc="upper left")
legend_red.get_texts()[0].set_multialignment("left")
ax.add_artist(legend_red)
# LSM-tracing-location hatch key, on the top left just below the red key.
hatch_handle = [mpatches.Patch(facecolor="white", edgecolor="black",
                               hatch="//", label="LSM tracing location")]
legend_hatch = ax.legend(handles=hatch_handle, loc="upper left",
                         bbox_to_anchor=(0, 0.83))
ax.add_artist(legend_hatch)

plt.tight_layout()
plt.savefig("benchmark_results.pdf", dpi=300, format="pdf")
print("Wrote benchmark_results.pdf")
