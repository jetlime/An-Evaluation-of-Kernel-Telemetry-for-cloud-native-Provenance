import pandas as pd
import matplotlib.pyplot as plt
import numpy as np

# -----------------------------
# Load CSV data
# -----------------------------
df = pd.read_csv("histogram_syscall_count.csv")
df["count"] = pd.to_numeric(df["count"], errors="coerce")

# -----------------------------
# Load monitored syscalls
# -----------------------------
with open("./monitored-syscalls-intersection", "r") as f:
    monitored_syscalls = [line.strip() for line in f if line.strip()]

df = df[df["syscall"].isin(monitored_syscalls)]

# -----------------------------
# Compute mean and std per tool & syscall per activity
# -----------------------------
stats_df = df.groupby(["activity", "syscall", "tool"])["count"].agg(["mean", "std"]).reset_index()
activities = stats_df["activity"].unique()

# -----------------------------
# Function to classify syscalls by magnitude
# -----------------------------
def classify_syscalls(pivot_mean):
    """Classify syscalls into magnitude groups based on mean counts."""
    max_vals = pivot_mean.max(axis=1)
    bins = [0, 10, 100, 1000, 10000, np.inf]  # adjust as needed
    labels = [f"{bins[i]}-{bins[i+1]-1}" for i in range(len(bins)-1)]
    return pd.cut(max_vals, bins=bins, labels=labels)

# -----------------------------
# Plot for each activity
# -----------------------------
for activity in activities:
    activity_df = stats_df[stats_df["activity"] == activity]
    
    pivot_mean = activity_df.pivot(index="syscall", columns="tool", values="mean")
    pivot_std = activity_df.pivot(index="syscall", columns="tool", values="std")
    
    # Classify syscalls
    magnitude_groups = classify_syscalls(pivot_mean)
    unique_groups = magnitude_groups.unique()
    
    # Create subplots
    fig, axes = plt.subplots(len(unique_groups), 1, figsize=(20, 6*len(unique_groups)), sharex=False)
    if len(unique_groups) == 1:
        axes = [axes]  # ensure iterable
    
    for ax, group in zip(axes, unique_groups):
        group_syscalls = pivot_mean[magnitude_groups == group]
        group_std = pivot_std.loc[group_syscalls.index]
        
        if group_syscalls.empty:
            continue
        
        group_syscalls.plot(
            kind="bar",
            yerr=group_std,
            capsize=5,
            ax=ax,
            edgecolor="black"
        )
        ax.set_yscale("linear")  # linear is better within magnitude group
        ax.set_title(f"Syscall Counts ({group}) for {activity}")
        ax.set_ylabel("Count")
        ax.set_xlabel("Syscall")
        ax.legend(title="Tool")
        ax.tick_params(axis='x', rotation=45)
        
    plt.tight_layout()
    plt.savefig(f"histogram_syscall_count_{activity}.png")

