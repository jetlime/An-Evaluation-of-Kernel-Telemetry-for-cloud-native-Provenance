import pandas as pd
import numpy as np
from itertools import combinations
from scipy.spatial.distance import pdist, squareform
programs=["tracee", "eaudit", "sysdig", "tetragon", "sysflow"]

df = pd.read_csv("histogram_syscall_count.csv")
df = df[df['tool'] != "reference"]

# Loop over each activity
activities = df['activity'].unique()
for activity in activities:
    print(f"\nActivity: {activity}")
    df_activity = df[df['activity'] == activity]
        
    # Group by tool and round, summing the counts
    round_totals = df_activity.groupby(['tool', 'round'])['count'].sum().reset_index()

    # Now compute average and std over rounds for each tool
    summary = round_totals.groupby('tool')['count'].agg(["mean","std"]).reset_index()

    summary.rename(columns={'mean': 'avg_total_count', 'std': 'std_total_count'}, inplace=True)

    print('Mean and stHistogram Dissimilirity across the 10 sampled runs, for each tool')
    print(summary)
