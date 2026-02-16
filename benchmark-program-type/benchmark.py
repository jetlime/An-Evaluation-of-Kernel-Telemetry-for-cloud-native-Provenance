import subprocess
import json
import re
import time
import os
import csv
from pathlib import Path

RUNS = 10
programs = [
    "kprobe",
    "tracing",
    "tracepoint",
    "lsm",
    "kprobe_security",
    "tracing_security"
]

ssh_cmd = os.environ.get(
    "SSH_CMD_CONNECT_CLIENT",
    "ssh client"
)

server_ip = os.environ.get(
    "IP_ADDR_SERVER",
    "10.193.192.113"
)

username = os.environ.get(
    "USER",
    "paul"
)

# contexts = {"getpgid": "../getpgid", "file": "docker exec bash-shell ./postmark", "process": "docker exec bash-shell bash ./shbm.sh"}
contexts = {"network": f'sudo -u {username} {ssh_cmd} "httperf --server {server_ip} --port 8000 --num-conns 50000 > /dev/null 2>&1"'}
results = {}

def run_cmd(cmd):
    """Run shell command and return stdout+stderr."""
    result = subprocess.run(
        cmd,
        shell=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return result.stdout

def perf_duration_mean(output):
    """Parse counter-value and variance from perf JSON."""
    try:
        data = json.loads(output)
        return (float(data["counter-value"]), float(data["variance"]))
    except Exception:
        raise RuntimeError("Failed to parse perf JSON output")


def calc_stats(output, baseline_mean):
    """Return (overhead %, std % normalized)."""

    mean,std_p = perf_duration_mean(output)

    overhead = ((mean - baseline_mean) / baseline_mean) * 100
    std = std_p * mean / baseline_mean

    return mean, overhead, std


def get_bpf_run_count(program, runs):
    """Aggregate run_cnt from bpftool."""
    ebpf_prog_list = run_cmd("sudo bpftool prog list")

    search_program = program.split("_")[0]
    entries = re.findall(
        rf"\d+:\s+({search_program})\s*name {search_program}.*?run_cnt (\d+)",
        ebpf_prog_list,
        re.S,
    )
    total = 0
    for _, entry in entries:
        total += int(entry)
    return total / runs if runs else 0


def count_written_traces(program, context, runs):
    """Count written trace lines."""
    path = Path(f"./traces/{context}/{program}.log")

    if not path.exists():
        return 0

    with open(path) as f:
        lines = sum(1 for _ in f)

    return (lines - 1) / runs if runs else 0


def start_docker_services():
    run_cmd(
        "docker compose -f ../docker-compose-prog-type-benchmark.yml up -d"
    )


def stop_docker_services():
    run_cmd(
        "docker compose -f ../docker-compose-prog-type-benchmark.yml down"
    )


for context, workload_command in contexts.items():
    if context != "getpgid": start_docker_services()
    os.makedirs(f"./traces/{context}", exist_ok=True)
    print(f"{context} activity context:")

    # Dry-run
    _ = run_cmd(
        f"sudo perf stat -e duration_time -r {RUNS} -j {workload_command}"
    )

    baseline_output = run_cmd(
        f"sudo perf stat -e duration_time -r {RUNS} -j {workload_command} 2>&1"
    )

    baseline_mean, _ = perf_duration_mean(baseline_output)

    print(f"{'Baseline mean duration_time:':<30} {baseline_mean:<35}")
    print(
        f"{'Prog. type':<30} "
        f"{'Perf. overhead':<35} "
        f"{'eBPF run count':<15} "
        f"{'Written traces':<15}"
    )

    for program in programs:
        # ...existing code...
        proc = subprocess.Popen(["sudo", f"./{context}_{program}"])
        time.sleep(10)
        output = run_cmd(f"sudo perf stat -e duration_time -r {RUNS} -j {workload_command} 2>&1")
        mean, overhead, std = calc_stats(output, baseline_mean)
        time.sleep(10)
        total_bpf_run_cnt = get_bpf_run_count(program, RUNS)
        proc.terminate()
        proc.wait()
        written_traces = count_written_traces(program, context, RUNS)
        print(
            f"{program:<31}"
            f"+{overhead:.2f}% (+/- {std:.2f}%){'':<16}"
            f"{total_bpf_run_cnt:<16.1f}"
            f"{written_traces:<15.1f}"
        )
        # CSV: context,probe_type,traces_lsm,overhead_percent
        is_security = "_security" in program or program == "lsm"
        results[f"{context}_{program}"] = {
            "context": context,
            "probe_type": program,
            "overhead_percent": overhead,
            "std": std,
            "traces_lsm": is_security
        }
    if context != "getpgid": stop_docker_services()

csv_file = "benchmark_results.csv"
with open(csv_file, "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=["context", "probe_type", "traces_lsm", "overhead_percent", "std"])
    writer.writeheader()
    for row in results.values():
        writer.writerow(row)

print(f"Results written to {csv_file}")

print(results)
