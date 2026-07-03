#!/usr/bin/env python3
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "helpers"))
from paired_overhead import (
    Loader, capture_window, compose_up, count_written_traces,
    docker_cgroup_dir, ensure_docker_image, measure_paired_overhead, sh,
    write_csv,
)


def rnd(value, digits=4):
    return None if value is None else round(value, digits)


def pct(value):
    return "NA" if value is None else f"{value:.2f}%"

OH_REPS = int(os.environ.get("OH_REPS", 10))
ATTACH_S = int(os.environ.get("ATTACH_S", 3))
SETTLE_S = int(os.environ.get("SETTLE_S", 3))

# The *_ret variants instrument the RETURN in addition to the entrance: an
# entry hook alone cannot tell whether the event actually took place. At the
# syscall location the call can still be refused by an LSM or fail later in the
# kernel; at the LSM location (the *_security_ret variants) the security_ hook
# itself can refuse the operation. Either way a faithful tracer hooks the
# entrance for the arguments and the return for the outcome, correlated through
# a map (see helpers/program_type_benchmark.h). The delta against the
# entry-only variant isolates the return-tracing cost.
PROGRAMS = [
    "kprobe",
    "kprobe_ret",
    "tracing",
    "tracing_ret",
    "tracepoint",
    "tracepoint_ret",
    "lsm",
    "kprobe_security",
    "kprobe_security_ret",
    "tracing_security",
    "tracing_security_ret",
]

CONTEXTS = {
    "file": {
        "workload": "docker exec bash-shell ./postmark",
        "cpu_containers": ["bash-shell"],
        "header_lines": 1,
        # postmark is short (~1.5 s/run); batch 10 runs into one timed
        # measurement so the capture cost dominates the per-run jitter (the
        # macro benchmark's OH_WORK_REPS_DEFAULT[file]=10). Other contexts run
        # once per measurement (their single run is already long enough).
        "work_reps": 10,
    },
    # # "process": {
    # #     "workload": "docker exec bash-shell bash ./shbm.sh",
    # #     "cpu_containers": ["bash-shell"],
    # #     "header_lines": 1,
    # # },
    # "network": {
    #     "workload": "httperf --server localhost --port 8000 --num-conns 50000",
    #     "cpu_containers": ["raw-server"],  # the web-server container
    #     "header_lines": 2,
    # },
}

COMPOSE = "../docker-compose-prog-type-benchmark.yml"


def main():
    selected = os.environ.get(
        "BENCH_CONTEXTS", ",".join(CONTEXTS)
    ).split(",")

    # The bash-shell image only exists locally; build it from the repo
    # Dockerfile on first use (compose cannot pull it from anywhere).
    ensure_docker_image("ebpf-benchmark-bash-shell", "..")

    rows, raw_rows = [], []
    for context in selected:
        cfg = CONTEXTS[context]
        compose_up(COMPOSE)
        os.makedirs(f"./traces/{context}", exist_ok=True)
        # Resolve the cgroup dirs only after compose up — container restarts
        # change the cgroup paths.
        cgroup_dirs = [docker_cgroup_dir(c) for c in cfg["cpu_containers"]]

        print(f"\n===== {context} activity context "
              f"(reps={OH_REPS} =====")
        for program in PROGRAMS:
            print(f"--- {context}_{program} ---")
            loader = Loader(f"./{context}_{program}", attach_s=ATTACH_S)
            res = measure_paired_overhead(
                cfg["workload"], loader.start, loader.stop,
                reps=OH_REPS, settle_s=SETTLE_S,
                work_reps=cfg.get("work_reps", 1),
                cgroup_dirs=cgroup_dirs,
            )

            # Secondary metrics from one clean capture window, normalised per
            # workload run. Matching the BPF type column mirrors the old
            # drivers' bpftool grep (kprobe_security -> "kprobe", etc.).
            bpf_type = program.split("_")[0]
            run_cnt = capture_window(
                cfg["workload"], loader, bpf_type, settle_s=SETTLE_S,
            ) 
            traces = count_written_traces(
                f"./traces/{context}/{program}.log",
                cfg["header_lines"],
                runs=1,
            )

            print(f"==> overhead (median of {OH_REPS} reps): "
                  f"wall {pct(res['overhead_wall_pct'])} "
                  f"(+- {res['overhead_wall_stddev_pct']:.2f}%), "
                  f"cpu {pct(res['overhead_cpu_pct'])} "
                  f"(+- {res['overhead_cpu_stddev_pct']:.2f}%) | "
                  f"run_cnt={run_cnt:.1f}/run traces={traces:.1f}/run")

            is_security = "_security" in program or program == "lsm"
            rows.append({
                "context": context,
                "probe_type": program,
                "traces_lsm": is_security,
                # Wall-clock keeps the old column names (benchmark_plot.py
                # reads overhead_percent/std); CPU time extends the schema.
                "overhead_percent": rnd(res["overhead_wall_pct"]),
                "std": rnd(res["overhead_wall_stddev_pct"]),
                "overhead_cpu_percent": rnd(res["overhead_cpu_pct"]),
                "std_cpu": rnd(res["overhead_cpu_stddev_pct"]),
                "reps": res["reps"],
                "baseline_wall_s": res["baseline_wall_s"],
                "capture_wall_s": res["capture_wall_s"],
                "baseline_cpu_s": res["baseline_cpu_s"],
                "capture_cpu_s": res["capture_cpu_s"],
                "bpf_run_cnt": round(run_cnt, 1),
                "written_traces": round(traces, 1),
            })
            for r in res["raw"]:
                raw_rows.append({"context": context, "probe_type": program, **r})
        sh(f"docker compose -f {COMPOSE} down")

    if not rows:
        print("No contexts ran — nothing to write")
        return
    write_csv("benchmark_results.csv", rows, list(rows[0].keys()))
    print("\nResults written to benchmark_results.csv "
          "(raw reps in benchmark_results_raw.csv)")


if __name__ == "__main__":
    main()
