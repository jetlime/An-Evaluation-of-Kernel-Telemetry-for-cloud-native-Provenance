import pandas as pd
import seaborn as sns
import matplotlib.pyplot as plt
import numpy as np
import matplotlib.patches as mpatches

df = pd.read_csv("benchmark_results.csv")

# Entry+return variants: the *_ret rows are not drawn as bars of their own
is_ret = df["probe_type"].str.endswith("_ret")
ret_overhead = {
    (r["context"], r["probe_type"][: -len("_ret")]):
        (r["overhead_percent"], r["std"], r["run_cnt"])
    for _, r in df[is_ret].iterrows()
}
df = df[~is_ret].copy()

df["traces_lsm"] = df["traces_lsm"].astype(str).str.strip().str.lower() == "true"
df["is_security"] = df["probe_type"].str.endswith("_security")

print(df)

df["probe_type_base"] = df["probe_type"].str.replace("_security$", "", regex=True)
orig_probe_types = list(df["probe_type_base"].unique())
probe_types_base = []
used = set()
for pt in orig_probe_types:
    if pt in used:
        continue
    # append the current type
    probe_types_base.append(pt)
    used.add(pt)
    # if this is a tracepoint variant, try to find a matching LSM variant and append it immediately after
    if "tracepoint" in pt.lower():
        base_key = pt.lower().replace("tracepoint", "").strip(" _-")
        for cand in orig_probe_types:
            if cand in used:
                continue
            if "lsm" in cand.lower():
                cand_key = cand.lower().replace("lsm", "").strip(" _-")
                if cand_key == base_key:
                    probe_types_base.append(cand)
                    used.add(cand)
                    break
# append any remaining types in original order
for pt in orig_probe_types:
    if pt not in used:
        probe_types_base.append(pt)
        used.add(pt)

# Order groups: tracing -> kprobe -> tracepoint -> lsm -> others (preserve relative order within groups)
tracing_items = [p for p in probe_types_base if "tracing" in p.lower()]
kprobe_items = [p for p in probe_types_base if "kprobe" in p.lower()]
tracepoint_items = [p for p in probe_types_base if "tracepoint" in p.lower()]
lsm_items = [p for p in probe_types_base if "lsm" in p.lower()]
other_items = [p for p in probe_types_base if all(k not in p.lower() for k in ("tracing", "kprobe", "tracepoint", "lsm"))]
probe_types_base = tracing_items + kprobe_items + tracepoint_items + lsm_items + other_items
contexts = df["context"].unique()

palette = sns.color_palette("tab10", n_colors=len(probe_types_base))
color_map = dict(zip(probe_types_base, palette))
hatch_map = {True: "//", False: ""}  # True corresponds to LSM bars
combos = df.groupby(["probe_type_base", "is_security", "traces_lsm"]).ngroups
bar_width = 0.8 / combos
sns.set_theme(style="whitegrid", font_scale=1.2)
plt.rcParams.update({"font.weight": "bold", "axes.labelweight": "bold", "axes.titleweight": "bold"})

fig, ax = plt.subplots(figsize=(12, 6))


# Create sorted list of (probe_type_base, is_security, traces_lsm) combos
combo_list = []
for pt_base in probe_types_base:
    for is_sec in [False, True]:
        for lsm in [False, True]:
            if ((df["probe_type_base"] == pt_base) & (df["is_security"] == is_sec) & (df["traces_lsm"] == lsm)).any():
                combo_list.append((pt_base, is_sec, lsm))

x_base = np.arange(len(contexts))

for i, (pt_base, is_sec, lsm) in enumerate(combo_list):
    subset = df[(df["probe_type_base"] == pt_base) & (df["is_security"] == is_sec) & (df["traces_lsm"] == lsm)]
    values = []
    stds = []
    run_cnts = []
    ret_extras = []   # additional overhead of also tracing the syscall return
    ret_stds = []
    ret_run_cnts = []
    for ctx in contexts:
        row = subset[subset["context"] == ctx]
        if len(row) > 0:
            base_overhead = row["overhead_percent"].values[0]
            values.append(base_overhead)
            stds.append(row["std"].values[0])
            run_cnts.append(int(row["run_cnt"].values[0]))
            ro = ret_overhead.get((ctx, row["probe_type"].values[0]))
            if ro is not None:
                extra = ro[0] - base_overhead
                if extra < 0:
                    print(f"WARNING: {ctx}/{row['probe_type'].values[0]}: "
                          f"return-tracing overhead ({ro[0]:.2f}%) below the "
                          f"entry-only overhead ({base_overhead:.2f}%) — "
                          f"clamping the stacked segment to 0 (noise)")
                ret_extras.append(max(extra, 0))
                ret_stds.append(ro[1])
                ret_run_cnts.append(int(ro[2]))
            else:
                ret_extras.append(0)
                ret_stds.append(0)
                ret_run_cnts.append(0)
        else:
            values.append(0)
            stds.append(0)
            run_cnts.append(0)
            ret_extras.append(0)
            ret_stds.append(0)
            ret_run_cnts.append(0)
    offset = (i - len(combo_list) / 2 + 0.5) * bar_width
    ax.bar(x_base + offset, values, bar_width * .9,
           color=color_map[pt_base], hatch=hatch_map[lsm], edgecolor="black", linewidth=0.5,
           yerr=stds, capsize=4, ecolor='black', error_kw={'elinewidth':1})
    if any(ret_extras):
        ax.bar(x_base + offset, ret_extras, bar_width * .9,
               bottom=values,
               color=color_map[pt_base], hatch="..", alpha=0.65,
               edgecolor="black", linewidth=0.5,
               yerr=ret_stds, capsize=4, ecolor='black',
               error_kw={'elinewidth': 1})
    # Annotate each bar with run_cnt in red at the top
    for j in range(len(contexts)):
        cnt = ret_run_cnts[j] if ret_extras[j] > 0 else run_cnts[j]
        if cnt == 0:
            continue
        top = values[j] + ret_extras[j]
        err = ret_stds[j] if ret_extras[j] > 0 else stds[j]
        label = f"{cnt:,}k"
        ax.text(x_base[j] + offset, top + err + 0.3, label,
                ha='center', va='bottom', color='red',
                fontsize=12, fontweight='bold')

ax.set_xticks(x_base)
ax.set_xticklabels([f'$\it{{{c}}}$' for c in contexts])
ax.set_xlabel("Workload")
ax.set_ylabel("Overhead (%)")

color_handles = [
    mpatches.Patch(facecolor=color_map[pt_base], edgecolor="black", label=pt_base)
    for pt_base in probe_types_base
]
legend2 = ax.legend(handles=color_handles, title="Program type",
                    loc="upper right", bbox_to_anchor=(1, 0.72))
ax.add_artist(legend2)
hatch_handles = [
    mpatches.Patch(facecolor="white", edgecolor="black", hatch="//", label="LSM interface"),
    mpatches.Patch(facecolor="white", edgecolor="black", hatch="", label="System call"),
    mpatches.Patch(facecolor="white", edgecolor="black", hatch="..", alpha=0.65,
                   label="+ syscall return tracing"),
]
legend1 = ax.legend(handles=hatch_handles, title="Tracing location",
                    loc="upper right")
ax.add_artist(legend1)
run_cnt_handle = plt.Line2D([], [], color='red', marker='$N$', linestyle='None',
                            markersize=14, label='# eBPF prog. executions per\nworkload run (k = thousands)')
legend3 = ax.legend(handles=[run_cnt_handle], loc="upper left")
legend3.get_texts()[0].set_multialignment('left')
ax.add_artist(legend3)

plt.tight_layout()
plt.savefig("benchmark_results.pdf", dpi=300, format="pdf")
