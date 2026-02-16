import pandas as pd
import matplotlib.pyplot as plt
import numpy as np

witness_syscall = "close"
# Load CSV
df = pd.read_csv("histogram_syscall_count.csv")
df = df[df["syscall"] == witness_syscall]
# Ensure count is numeric
df["count"] = pd.to_numeric(df["count"], errors="coerce")

# Group by tool and activity: compute mean and std
stats_df = df.groupby(["tool", "activity"])["count"].agg(['mean','std']).reset_index()

# Iterate over each activity
for activity_name, sub_df in stats_df.groupby("activity"):
    # Pivot for plotting (tools as bars)
    pivot_mean = sub_df.pivot(index="activity", columns="tool", values="mean")
    pivot_std = sub_df.pivot(index="activity", columns="tool", values="std")

    # Plot
    ax = pivot_mean.plot(
        kind="bar",
        figsize=(8, 6),
        edgecolor="black",
        yerr=pivot_std,
        capsize=5
    )

    plt.title(f"Mean and Standard Deviation of 'close' syscall counts for Activity: {activity_name}")
    plt.xlabel("Activity")
    plt.ylabel("Count")
    plt.xticks(rotation=0)
    plt.legend(title="Tool")
    plt.tight_layout()

    # Annotate bars with mean ± std
    for i, act in enumerate(pivot_mean.index):
        for j, tool in enumerate(pivot_mean.columns):
            mean_val = pivot_mean.loc[act, tool]
            std_val = pivot_std.loc[act, tool]
            if not np.isnan(mean_val):
                ax.text(
                    i + j*0.2 - 0.4,  # adjust x position for grouped bars
                    mean_val + (std_val if not np.isnan(std_val) else 0) + 0.01*mean_val,
                    f"{mean_val:.1f}±{std_val:.1f}" if not np.isnan(std_val) else f"{mean_val:.1f}",
                    ha="center",
                    va="bottom",
                    fontsize=9
                )

    # Save per activity
    plt.savefig(f"witness_syscall_count_{activity_name}.png")
    plt.close()
