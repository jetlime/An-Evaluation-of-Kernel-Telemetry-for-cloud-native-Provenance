import pandas as pd
import numpy as np

CLOSE = 1 << 10  # 1024

def pre_process(log_path):
    df = pd.read_csv(log_path, low_memory=False)
    # Pre-processing
    columns_to_remove = ["proc.gid","proc.group","proc.tid","proc.uid","ts","proc.tty","proc.entry","proc.env","proc.createts","pproc.pid","pproc.gid","pproc.uid","pproc.group","pproc.tty","pproc.entry","pproc.env","pproc.user","pproc.cwd","pproc.exe","pproc.args","pproc.createts",'ret',"proc.cwd",'ts_uts','endts',"endts_uts","version","schema","tags", "container.imageid","container.image","container.type","container.privileged","pod.id","pod.name",'pod.nname',"pod.hostip","pod.internalip","pod.ns","pod.rstrtcnt","pod.services","node.id","node.ip",'k8s.action','k8s.kind','k8s.msg', "flow.rops", "flow.wbytes", 'flow.wops', "pf.nthreads", "pf.nexits", "pf.nerrors", "container.id" ,"container.name", "net.proto", "net.sport", "net.dport", "net.sip", "net.dip","res" ,"flow.rbytes", "file.newpath", "state", "file.openflags", "file.type", "proc.user","filename", "file.fd"]  # replace with your actual column names
    df = df.drop(columns=columns_to_remove)
    return df

# Ground truth values
ground_truth = {
    "File Activity": 100000,
    "Process Activity": 250000,
    "Network Activity": 100000
}

# Store results from 10 runs
results = {
    "File Activity": [],
    "Process Activity": [],
    "Network Activity": []
}

# Run experiment for 10 runs
for i in range(1,11):

    # File activity
    df_filtered = pre_process(f"../traces/sysflow/file_run{i}.log")
    df_filtered = df_filtered[(df_filtered["opflags_bitmap"] & CLOSE) == CLOSE]
    df_filtered = df_filtered[df_filtered["type"]=="FF"]
    results["File Activity"].append(df_filtered.shape[0])

    # Process activity
    df_filtered = pre_process(f"../traces/sysflow/process_run{i}.log")
    df_filtered = df_filtered[(df_filtered["opflags_bitmap"] & CLOSE) == CLOSE]
    df_filtered = df_filtered[df_filtered["type"]=="FF"]
    results["Process Activity"].append(df_filtered.shape[0])


    # Network Activity
    df_filtered = pre_process(f"../traces/sysflow/network_run{i}.log")
    df_filtered = df_filtered[(df_filtered["opflags_bitmap"] & CLOSE) == CLOSE]
    df_filtered = df_filtered[df_filtered["type"].isin(["NF", "FF"])]
    results["Network Activity"].append(df_filtered.shape[0])


# Compute mean and std
summary = []
for activity, values in results.items():
    mean_val = np.mean(values)
    std_val = np.std(values)
    summary.append([activity, mean_val, std_val, ground_truth[activity]])

# Convert to DataFrame for nice formatting
df_summary = pd.DataFrame(summary, columns=["Activity", "Mean", "Std Dev", "Ground Truth"])

# Print markdown table
print(df_summary.to_markdown(index=False))