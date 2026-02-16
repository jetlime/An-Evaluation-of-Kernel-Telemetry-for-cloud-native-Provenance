import pandas as pd
import seaborn as sns
import matplotlib.pyplot as plt
import numpy as np
import matplotlib.patches as mpatches

# Load data
columns = ["context", "probe_type", "traces_lsm", "overhead_percent", "std"]
df = pd.read_csv("benchmark_results.csv", names=columns, skiprows=1)

# Ensure 'traces_lsm' is boolean
df["traces_lsm"] = df["traces_lsm"].astype(str).str.strip().str.lower() == "true"
# Ensure 'is_security' column exists by deriving it from 'probe_type'
df["is_security"] = df["probe_type"].str.endswith("_security")

print(df)

# Normalize probe types by removing '_security' for color/label
df["probe_type_base"] = df["probe_type"].str.replace("_security$", "", regex=True)
# Reorder probe types: keep original order but place any LSM variant right after its tracepoint counterpart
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

# Color per normalized probe type
palette = sns.color_palette("tab10", n_colors=len(probe_types_base))
color_map = dict(zip(probe_types_base, palette))

# Update hatch map to apply hatching to LSM bars
hatch_map = {True: "//", False: ""}  # True corresponds to LSM bars


# Build grouped bar positions
combos = df.groupby(["probe_type_base", "is_security", "traces_lsm"]).ngroups
bar_width = 0.8 / combos

# Increase font size by 2 points and render all text bold
sns.set_theme(style="whitegrid", font_scale=1.2)
plt.rcParams.update({"font.weight": "bold", "axes.labelweight": "bold", "axes.titleweight": "bold"})

fig, ax = plt.subplots(figsize=(12, 6))


# Create sorted list of (probe_type_base, is_security, traces_lsm) combos
combo_list = []
for pt_base in probe_types_base:
    for is_sec in [False, True]:
        # append non-LSM (traces_lsm=False) first, then LSM (traces_lsm=True)
        for lsm in [False, True]:
            if ((df["probe_type_base"] == pt_base) & (df["is_security"] == is_sec) & (df["traces_lsm"] == lsm)).any():
                combo_list.append((pt_base, is_sec, lsm))

x_base = np.arange(len(contexts))

for i, (pt_base, is_sec, lsm) in enumerate(combo_list):
    subset = df[(df["probe_type_base"] == pt_base) & (df["is_security"] == is_sec) & (df["traces_lsm"] == lsm)]
    values = []
    stds = []
    for ctx in contexts:
        row = subset[subset["context"] == ctx]
        if len(row) > 0:
            values.append(row["overhead_percent"].values[0])
            stds.append(row["std"].values[0])
        else:
            values.append(0)
            stds.append(0)
    offset = (i - len(combo_list) / 2 + 0.5) * bar_width
    ax.bar(x_base + offset, values, bar_width * .9,
           color=color_map[pt_base], hatch=hatch_map[lsm], edgecolor="black", linewidth=0.5,
           yerr=stds, capsize=4, ecolor='black', error_kw={'elinewidth':1})

ax.set_xticks(x_base)
ax.set_xticklabels(contexts)

# Axis labels
ax.set_xlabel("Activity context")
ax.set_ylabel("Overhead (%)")

# Legend 1: colors for probe types (normalized)
color_handles = [
    mpatches.Patch(facecolor=color_map[pt_base], edgecolor="black", label=pt_base)
    for pt_base in probe_types_base
]
legend1 = ax.legend(handles=color_handles, title="Program type", bbox_to_anchor=(.8, 1))
ax.add_artist(legend1)

# Legend 2: hatch for _security
hatch_handles = [
    mpatches.Patch(facecolor="white", edgecolor="black", hatch="//", label="LSM interface"),
    mpatches.Patch(facecolor="white", edgecolor="black", hatch="", label="System call"),
]
# Adjust the position of the second legend to ensure it is visible and does not overlap with the first legend
legend2 = ax.legend(handles=hatch_handles, title="Tracing location", loc="upper right")
ax.add_artist(legend2)

# Legend 3: hatch for trace target (if needed)
# If you want to keep the trace target legend, you can add a third legend or merge with above.

plt.tight_layout()
plt.savefig("benchmark_results.pdf", dpi=300, format="pdf")
