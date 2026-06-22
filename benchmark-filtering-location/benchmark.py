#!/usr/bin/env python3
"""Filtering-location benchmark — WHERE should a cgroup-scoped tracer drop the
events it does not care about? One container (the "tracked" one) is traced
while an identical "untracked" container runs the same workload alongside it,
and the capture overhead is measured for three filtering locations:

  pre  — filter BEFORE the eBPF program runs. Only an LSM program can: it is
         attached to the tracked container's cgroup (bpf_program__attach_cgroup),
         so the kernel never enters the program for the untracked container.
         Loader: ./pre_{context}_lsm <tracked cgroup PATH>.
  in   — filter INSIDE the eBPF program. The program runs for every container,
         but compares bpf_get_current_cgroup_id() against the tracked container's
         cgroup id and returns early otherwise.
         Loader: ./in_{context}_{program} <tracked cgroup id (inode)>.
  post — NO in-kernel filter. The unfiltered benchmark-program-type loaders
         trace every container; filtering would happen later in userspace.
         Loader: ../benchmark-program-type/{context}_{program} (no arg).

This reuses the paired-overhead methodology shared with benchmark-program-type
(see helpers/paired_overhead.py: paired alternating baseline/capture reps,
median of per-rep ratios, wall-clock AND CPU time). CPU time is the cgroup v2
cpu.stat delta of BOTH containers doing the traced work, since the workload
runs in the containers, not in this driver.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "helpers"))
from paired_overhead import (
    Loader, capture_window, compose_up, count_written_traces,
    docker_cgroup_dir, ensure_docker_image, measure_paired_overhead, median,
    sh, sh_out, write_csv,
)


def rnd(value, digits=4):
    return None if value is None else round(value, digits)


def pct(value):
    return "NA" if value is None else f"{value:.2f}%"


# Markdown results table mirroring the paper's Table 5 (the overhead cell lists
# the three activity contexts in this fixed order; the written-traces column is
# shared per filtering method, so it is printed once on the method's first row).
CONTEXT_ORDER = ["network", "process"] # file
PROBE_LABEL = {"lsm": "LSM", "kprobe": "kprobe", "tracing": "tracing"}


def markdown_table(rows):
    by_key = {(r["filter_location"], r["probe_type"], r["context"]): r
              for r in rows}

    def overhead_cell(loc, prog):
        parts = []
        for ctx in CONTEXT_ORDER:
            r = by_key.get((loc, prog, ctx))
            if r is None or r["overhead_percent"] is None:
                parts.append("NA")
            else:
                parts.append(f"{r['overhead_percent']:.2f}% (±{r['std']:.2f})")
        return " / ".join(parts)

    lines = [
        "| filtering | program type | "
        "performance overhead<br>_network / file / process_ | "
        "# written traces |",
        "|---|---|---|---|",
    ]
    for loc, programs in LOCATIONS.items():
        wt = [r["written_traces"] for r in rows
              if r["filter_location"] == loc and r["written_traces"]]
        wt_label = f"~{round(median(wt) / 1000)}k" if wt else "NA"
        for i, prog in enumerate(programs):
            filt = f"_{loc}_" if i == 0 else ""
            traces = wt_label if i == 0 else ""
            lines.append(
                f"| {filt} | _{PROBE_LABEL[prog]}_ | "
                f"{overhead_cell(loc, prog)} | {traces} |")
    return "\n".join(lines)


OH_REPS = int(os.environ.get("OH_REPS", 10))
ATTACH_S = int(os.environ.get("ATTACH_S", 3))
SETTLE_S = int(os.environ.get("SETTLE_S", 3))

# Remote httperf client for the network context (the old driver's host vars).
NET_INTERFACE = os.environ.get("NET_INTERFACE", "enp11s0f0")
SSH_CMD_CONNECT_CLIENT = os.environ.get(
    "SSH_CMD_CONNECT_CLIENT", "ssh paul@192.168.1.112 -p 443")

# Everything happens at the LSM TRACING LOCATION (see ../paper_0/main_isc.tex
# §sec:overhead-program-type): LSM programs attach to the LSM interface, and
# kprobe/tracing programs to the semantically equivalent security_ function.
# tracepoint programs cannot attach at the LSM location, so they are excluded.
# Only LSM can pre-filter (cgroup attach); in/post run all three probe types.
LOCATIONS = {
    "pre": ["lsm"],
    "in": ["lsm", "kprobe", "tracing"],
    "post": ["lsm", "kprobe", "tracing"],
}


def network_workload():
    """The old driver's network workload: a remote client hits the tracked
    (port 8000) and untracked (port 8001) web-server containers via httperf."""
    ip = sh_out(
        f"ip addr show {NET_INTERFACE} | "
        r"grep -oP '(?<=inet\s)\d+(\.\d+){3}'"
    ).strip()
    return (f"sudo -u paul {SSH_CMD_CONNECT_CLIENT} "
            f"\"httperf --server {ip} --port 8000 --num-conns 50000 ; "
            f"httperf --server {ip} --port 8001 --num-conns 50000 "
            f"> /dev/null 2>&1\"")


# Each context runs the SAME workload in the tracked and untracked container,
# back to back. cpu_containers are both containers (the cgroup cpu.stat delta
# is summed over them — that is where the traced work is actually charged).
CONTEXTS = {
    # "file": {
    #     "workload": ("docker exec bash-shell-untracked ./postmark ; "
    #                  "docker exec bash-shell-tracked ./postmark"),
    #     "tracked": "bash-shell-tracked",
    #     "cpu_containers": ["bash-shell-untracked", "bash-shell-tracked"],
    #     "header_lines": 1,
    #     # postmark is short (~1.5 s/run); batch 10 runs into one timed
    #     # measurement so the capture cost dominates the per-run jitter (the
    #     # macro benchmark's OH_WORK_REPS_DEFAULT[file]=10).
    #     "work_reps": 10,
    # },
    "process": {
        "workload": ("docker exec bash-shell-untracked bash ./shbm.sh ; "
                     "docker exec bash-shell-tracked bash ./shbm.sh"),
        "tracked": "bash-shell-tracked",
        "cpu_containers": ["bash-shell-untracked", "bash-shell-tracked"],
        "header_lines": 1,
    },
    # network needs a remote httperf client reachable over SSH_CMD_CONNECT_CLIENT
    # and the host's NET_INTERFACE; enable with BENCH_CONTEXTS=...,network.
    "network": {
        "workload": None,  # built at runtime by network_workload()
        "tracked": "web-server-tracked",
        "cpu_containers": ["web-server-untracked", "web-server-tracked"],
        "header_lines": 2,
    },
}

COMPOSE = "../docker-compose-collection-granularity-benchmark.yml"


def loader_spec(location, context, program, tracked_cg_dir, cgroup_id):
    """Loader path, CLI args, and trace-log path for one (location, program).
    The pre/in loaders write under ./traces/filter-{pre,in}-bpf/; the post
    loaders are the unfiltered benchmark-program-type binaries, which write
    ./traces/{context}/ relative to THIS cwd (the old driver's post-BPF path).

    All loaders sit at the LSM tracing location: the pre/in kprobe/tracing
    programs hook the security_ function, and the post case uses the
    program-type _security variants (kprobe/tracing on the same function);
    the LSM program attaches to the LSM interface directly in every case."""
    if location == "pre":
        return (f"./pre_{context}_{program}", (tracked_cg_dir,),
                f"./traces/filter-pre-bpf/{context}/{program}.log")
    if location == "in":
        return (f"./in_{context}_{program}", (cgroup_id,),
                f"./traces/filter-in-bpf/{context}/{program}.log")
    suffix = "" if program == "lsm" else "_security"
    name = f"{context}_{program}{suffix}"
    return (f"../benchmark-program-type/{name}", (),
            f"./traces/{context}/{name}.log")


def main():
    selected = os.environ.get(
        "BENCH_CONTEXTS", "process"
    ).split(",")

    # The bash-shell image only exists locally; build it from the repo
    # Dockerfile on first use (compose cannot pull it from anywhere).
    ensure_docker_image("ebpf-benchmark-bash-shell", "..")

    rows, raw_rows = [], []
    for context in selected:
        cfg = CONTEXTS[context]
        workload = cfg["workload"] or network_workload()
        compose_up(COMPOSE)

        # Resolve the cgroup identifiers only after compose up — container
        # restarts change the cgroup paths/ids. pre wants the tracked cgroup
        # PATH (to attach to); in wants its inode id (`stat -Lc %i`).
        tracked_cg_dir = docker_cgroup_dir(cfg["tracked"])
        cgroup_id = os.stat(tracked_cg_dir).st_ino
        cpu_cgroup_dirs = [docker_cgroup_dir(c) for c in cfg["cpu_containers"]]
        for sub in ("filter-pre-bpf", "filter-in-bpf", ""):
            os.makedirs(os.path.join("./traces", sub, context), exist_ok=True)

        print(f"\n===== {context} activity context (reps={OH_REPS}) =====")
        for location, programs in LOCATIONS.items():
            for program in programs:
                path, args, trace_log = loader_spec(
                    location, context, program, tracked_cg_dir, cgroup_id)
                print(f"--- {context} / {location}-bpf / {program} ---")
                loader = Loader(path, args=args, attach_s=ATTACH_S)
                res = measure_paired_overhead(
                    workload, loader.start, loader.stop,
                    reps=OH_REPS, settle_s=SETTLE_S,
                    work_reps=cfg.get("work_reps", 1),
                    cgroup_dirs=cpu_cgroup_dirs,
                )

                # Secondary metrics from one clean capture window. The probe
                # type IS the bpftool type here (lsm/kprobe/tracepoint/tracing).
                run_cnt = capture_window(
                    workload, loader, program, settle_s=SETTLE_S,
                )
                traces = count_written_traces(
                    trace_log, cfg["header_lines"], runs=1,
                )

                print(f"==> overhead (median of {OH_REPS} reps): "
                      f"wall {pct(res['overhead_wall_pct'])} "
                      f"(+- {res['overhead_wall_stddev_pct']:.2f}%), "
                      f"cpu {pct(res['overhead_cpu_pct'])} "
                      f"(+- {res['overhead_cpu_stddev_pct']:.2f}%) | "
                      f"run_cnt={run_cnt:.1f}/run traces={traces:.1f}/run")

                rows.append({
                    "context": context,
                    "filter_location": location,
                    "probe_type": program,
                    "overhead_percent": rnd(res["overhead_cpu_pct"]),
                    "std": rnd(res["overhead_cpu_stddev_pct"]),
                    "reps": res["reps"],
                    "bpf_run_cnt": round(run_cnt, 1),
                    "written_traces": round(traces, 1),
                })
                for r in res["raw"]:
                    raw_rows.append({
                        "context": context, "filter_location": location,
                        "probe_type": program, **r,
                    })
        sh(f"docker compose -f {COMPOSE} down")

    if not rows:
        print("No contexts ran — nothing to write")
        return
    write_csv("benchmark_results.csv", rows, list(rows[0].keys()))
    write_csv("benchmark_results_raw.csv", raw_rows, list(raw_rows[0].keys()))

    table = markdown_table(rows)
    with open("benchmark_results.md", "w") as f:
        f.write(table + "\n")
    print("\n" + table)
    print("\nResults written to benchmark_results.csv "
          "(raw reps in benchmark_results_raw.csv, table in "
          "benchmark_results.md)")


if __name__ == "__main__":
    main()
