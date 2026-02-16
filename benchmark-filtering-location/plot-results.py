import seaborn as sns
import matplotlib.pyplot as plt
import pandas as pd

results = {
    "pre": {
        "network": [0,1,2,3,4,5,6,7,8,9],
        "process": [0,1.1,2.1,3.1,4.1,5.1,6.1,7.1,8.1,9.1,10.1],
        "file": [0,1.2,2.2,3.2,4.2,5.2,6.2,7.2,8.2,9.2,10.2],
    },
    "in": {
        "network": [1,2,3,4,5,6,7,8,9,10],
        "process": [1.1,2.1,3.1,4.1,5.1,6.1,7.1,8.1,9.1,10.1],
        "file": [1.2,2.2,3.2,4.2,5.2,6.2,7.2,8.2,9.2,10.2],
    },
}

# Convert to DataFrame
data = []
for stage, metrics in results.items():
    for metric in ["network", "process","file"]:
        for t, value in enumerate(metrics[metric]):
            data.append({"filtering": t, "overhead": value, "Filtering location": stage, "Activity context": metric})

df = pd.DataFrame(data)

# Plot
sns.set_theme(style="whitegrid")
plt.figure(figsize=(10, 6))
plot = sns.lineplot(
    data=df,
    x="filtering",
    y="overhead",
    hue="Filtering location",
    style="Activity context",
    markers=True,
    legend = "full",
    dashes=False,
)

plot.set(xlabel='Number of deployed containers receiving the same workload',
    ylabel='Performance overhead (%)',
    title='Performance overhead of tracing one container among a growing number of untraced containers')

# Save figure
fig = plot.get_figure()

fig.savefig("benchmark-evolving-untraced-containers-results.png")