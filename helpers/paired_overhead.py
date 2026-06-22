"""Paired execution-overhead measurement — the macro-benchmark methodology
(benchmark-macro/{benchmark.sh,lib.sh}) shared by the host-side benchmarks
(benchmark-program-type, benchmark-filtering-location).

A measurement compares a workload's duration with an eBPF capture program
loaded vs. not loaded. Two design rules make the resulting overhead sound:

 1. PAIRED, ALTERNATING reps. The baseline (capture OFF) and capture (capture
    ON) runs are timed BACK TO BACK within each repetition, so slow drift in
    page-cache/scheduler/thermal state cancels in their per-rep ratio. This
    replaces the old `perf stat -e duration_time -r N` design that measured one
    baseline block up front and differenced every later capture block against
    it: nothing tied a baseline sample to the capture sample it was compared
    with, so between-block drift dominated the small true overheads (the same
    flaw that produced negative overheads in the macro benchmark before its
    rewrite). The order of the two legs alternates each rep, because the second
    of two adjacent timed runs tends to be faster (cache warming, CPU turbo /
    governor ramp-up) — with a fixed order that position bias masquerades as
    systematically negative overhead. The reported overhead is the MEDIAN of
    the per-rep ratios (robust to an outlier rep) with the stddev across reps
    as the error bar. Keep the rep count EVEN: the alternation only cancels the
    position bias over pairs of reps.

 2. TWO CLOCKS. Each timed region records wall-clock AND CPU time (user+sys as
    reported by the OS). The CPU source depends on where the work happens:
      * local workloads: getrusage(RUSAGE_CHILDREN) deltas — wait() rusage
        propagates up the process tree, so every reaped descendant is counted
        (the same accounting the shell `time` builtin reports);
      * container-driven workloads (docker exec, or a local client like
        httperf hitting a dockerised server): cgroup v2 cpu.stat deltas of
        the container(s) doing the traced work — the local client process is
        not where the instrumented kernel paths run. The cgroup delta also
        counts the container's background activity over the window; the
        benchmark containers idle at ~zero CPU, so that is noise-level.
    The CPU-time overhead isolates the capture cost paid INLINE in the
    workload's execution (eBPF programs run in the workload's kernel context
    and are charged to its system time); wall-clock additionally reflects
    asynchronous interference (the loader's userspace perf-buffer consumer).

Every leg of a rep runs the same recipe — reset, warmup, (start capture),
settle, time, (stop capture) — so the ONLY difference between the baseline and
capture timings is whether capture is on.
"""

import json
import os
import resource
import subprocess
import time


def sh(cmd):
    """Run a shell command, discarding its output; return the exit code.
    stdin comes from /dev/null so an unexpected interactive prompt (sudo,
    a confirmation question) fails immediately instead of blocking invisibly
    on the terminal while stdout/stderr are discarded."""
    return subprocess.run(
        cmd, shell=True, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ).returncode


def sh_out(cmd):
    """Run a shell command and return its combined stdout+stderr as text."""
    return subprocess.run(
        cmd, shell=True, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    ).stdout


# ---------------------------------------------------------------------------
# Statistics (mirror _median/_stddev/overhead_pct in benchmark-macro/lib.sh)
# ---------------------------------------------------------------------------

def overhead_pct(baseline, capture):
    """Duration overhead percentage, or None when the baseline is zero
    (the macro benchmark's NA)."""
    if baseline <= 0:
        return None
    return (capture - baseline) / baseline * 100.0


def median(values):
    vals = sorted(v for v in values if v is not None)
    if not vals:
        return None
    mid = len(vals) // 2
    return vals[mid] if len(vals) % 2 else (vals[mid - 1] + vals[mid]) / 2


def stddev(values):
    vals = [v for v in values if v is not None]
    if len(vals) < 2:
        return 0.0
    mean = sum(vals) / len(vals)
    return (sum((v - mean) ** 2 for v in vals) / (len(vals) - 1)) ** 0.5


def _fmt_pct(p):
    return "NA" if p is None else f"{p:.2f}%"


# ---------------------------------------------------------------------------
# Timed region (wall + OS-reported CPU time)
# ---------------------------------------------------------------------------

def ensure_docker_image(image, build_dir):
    """Build a local docker image if it is not present. The compose files
    reference `ebpf-benchmark-bash-shell` by name only — it lives in no
    registry, so a fresh machine's `docker compose up` dies with 'pull access
    denied' unless the image was built from the repo Dockerfile first."""
    if sh(f"docker image inspect {image}") == 0:
        return
    print(f"docker image '{image}' not found — building it from {build_dir} "
          f"(one-time, takes a few minutes)...")
    out = sh_out(f"docker build -t {image} {build_dir}")
    if sh(f"docker image inspect {image}") != 0:
        raise RuntimeError(f"docker build of '{image}' failed:\n{out}")


def compose_up(compose_file):
    """docker compose up -d, raising WITH the compose output on failure —
    sh() would silently discard it and the run would only die later, on the
    first container lookup, with no hint of the real cause."""
    out = sh_out(f"docker compose -f {compose_file} up -d")
    # `docker compose up -d` can exit 0 in some failure modes; verify by
    # asking compose itself whether anything is actually running.
    running = sh_out(f"docker compose -f {compose_file} ps -q").strip()
    if not running:
        raise RuntimeError(f"docker compose up brought no containers up:\n{out}")


def docker_cgroup_dir(container):
    """The cgroup v2 directory of a running docker container, derived the way
    benchmark-filtering-location always has: container init pid -> its
    /proc/<pid>/cgroup path under /sys/fs/cgroup."""
    pid = sh_out(
        f"docker inspect {container} --format '{{{{.State.Pid}}}}'"
    ).strip()
    if not pid.isdigit() or pid == "0":
        raise RuntimeError(f"container '{container}' is not running")
    with open(f"/proc/{pid}/cgroup") as f:
        # cgroup v2: a single "0::<path>" line.
        path = f.read().strip().rsplit(":", 1)[-1]
    return "/sys/fs/cgroup" + path


def cgroup_cpu_s(cgroup_dirs):
    """Sum (user_s, system_s) from cpu.stat over the given cgroup v2 dirs."""
    user_us = sys_us = 0
    for d in cgroup_dirs:
        with open(os.path.join(d, "cpu.stat")) as f:
            for line in f:
                key, _, val = line.partition(" ")
                if key == "user_usec":
                    user_us += int(val)
                elif key == "system_usec":
                    sys_us += int(val)
    return user_us / 1e6, sys_us / 1e6


class Timing:
    def __init__(self, wall, user, sys_):
        self.wall, self.user, self.sys = wall, user, sys_

    @property
    def cpu(self):
        return self.user + self.sys


def time_workload(cmd, cgroup_dirs=None, work_reps=1):
    """Time ONE region that runs <cmd> back-to-back <work_reps> times (the macro
    benchmark's remote_time batching). For a short workload whose single run is
    swamped by per-run wall-clock jitter — postmark, the file context, at
    ~1.5 s/run — batching several runs into one timed measurement lets the
    capture cost dominate the jitter. The overhead is a ratio, so the batch
    factor cancels out of the percentage; it just stabilises it."""
    if cgroup_dirs:
        u0, s0 = cgroup_cpu_s(cgroup_dirs)
    else:
        r = resource.getrusage(resource.RUSAGE_CHILDREN)
        u0, s0 = r.ru_utime, r.ru_stime
    t0 = time.monotonic()
    for _ in range(work_reps):
        sh(cmd)
    wall = time.monotonic() - t0
    if cgroup_dirs:
        u1, s1 = cgroup_cpu_s(cgroup_dirs)
    else:
        r = resource.getrusage(resource.RUSAGE_CHILDREN)
        u1, s1 = r.ru_utime, r.ru_stime
    return Timing(wall, u1 - u0, s1 - s0)

class Loader:
    """One of the repo's eBPF loader binaries as a capture toggle. start()
    loads+attaches the programs (and truncates the loader's trace log — they
    fopen it with mode "w"); stop() detaches by ending the process.

    stop() sends SIGINT, NOT SIGTERM: the loaders install only a SIGINT
    handler, whose exit path fflush()es and fclose()s the trace log. The old
    drivers' `kill -15`/terminate() killed the process with the last stdio
    buffer unwritten, silently undercounting the written-traces metric.
    """

    def __init__(self, path, args=(), attach_s=10):
        self.path = path
        self.args = [str(a) for a in args]
        self.attach_s = attach_s
        self.proc = None

    def start(self):
        name = os.path.basename(self.path)
        # Clear any stale instance from an aborted run, then give the new one
        # time to JIT/attach its programs before the timed run (the old
        # drivers' post-start sleep, kept at the same default). pkill -f with
        # the first letter bracketed: -x would match on comm, which the kernel
        # truncates to 15 chars (loader names run longer), and the bracket
        # keeps the pattern from matching the shell carrying it in its argv.
        sh(f"sudo pkill -INT -f '[{name[0]}]{name[1:]}' && sleep 1")
        self.proc = subprocess.Popen(
            ["sudo", self.path, *self.args],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        time.sleep(self.attach_s)
        if self.proc.poll() is not None:
            raise RuntimeError(f"loader {self.path} exited at startup "
                               f"(rc={self.proc.returncode})")

    def stop(self):
        if self.proc is None:
            return
        if self.proc.poll() is None:
            sh(f"sudo kill -INT {self.proc.pid}")  # sudo relays to the loader
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                sh(f"sudo kill -KILL {self.proc.pid}")
                self.proc.wait()
        self.proc = None


def bpf_run_count(bpf_type):
    """Sum run_cnt over the loaded BPF programs of a given bpftool type
    (requires kernel.bpf_stats_enabled=1, as the README sets up). Matching on
    the type column mirrors the old drivers' `bpftool prog list` grep."""
    out = sh_out("sudo bpftool prog list -j")
    try:
        progs = json.loads(out)
    except json.JSONDecodeError:
        return 0
    return sum(p.get("run_cnt", 0) for p in progs if p.get("type") == bpf_type)


def count_written_traces(path, header_lines, runs):
    """Trace lines the loader wrote per workload run: line count minus the
    print_headers() preamble, normalised over the capture window's runs."""
    try:
        with open(path) as f:
            lines = sum(1 for _ in f)
    except FileNotFoundError:
        return 0.0
    return max(0, lines - header_lines) / runs if runs else 0.0


# ---------------------------------------------------------------------------
# The two measurement phases
# ---------------------------------------------------------------------------

def measure_paired_overhead(workload, start_capture, stop_capture, *,
                            reps=4, warmups=1, settle_s=3, work_reps=1,
                            cgroup_dirs=None, reset=None, log=print):
    """Phase A: capture overhead via paired, alternating, median-of-ratios reps
    (see the module docstring). start_capture/stop_capture are callables that
    toggle capture and block until it is live/gone; reset (optional) restores
    identical pre-measurement state and runs before EVERY leg. work_reps batches
    that many workload runs into ONE timed region (see time_workload) — raise it
    for a short workload (the file/postmark context) whose single run is too
    noisy to time stably. Returns a dict of aggregates plus the per-rep raw rows
    for the *_raw.csv audit trail."""
    if reps % 2:
        log(f"WARNING: reps={reps} is odd — the baseline/capture order "
            f"alternation only cancels position bias over pairs of reps; "
            f"use an even count")

    def leg(capturing):
        # Identical recipe for both legs (the macro benchmark's time_phase);
        # the only difference is whether capture is on. The warmup runs before
        # capture starts so it is never recorded in the trace log.
        if reset:
            reset()
        for _ in range(warmups):
            sh(workload)
        if capturing:
            start_capture()
        time.sleep(settle_s)
        timing = time_workload(workload, cgroup_dirs, work_reps)
        if capturing:
            stop_capture()
        return timing

    def announced_leg(capturing, rep):
        log(f"    rep {rep}/{reps}: timing "
            f"{'capture' if capturing else 'baseline'} leg "
            f"(warmup, settle {settle_s}s)...")
        return leg(capturing)

    raw, wall_ratios, cpu_ratios = [], [], []
    for rep in range(1, reps + 1):
        if rep % 2:  # alternate which leg is measured first
            base = announced_leg(False, rep)
            cap = announced_leg(True, rep)
        else:
            cap = announced_leg(True, rep)
            base = announced_leg(False, rep)
        ow = overhead_pct(base.wall, cap.wall)
        oc = overhead_pct(base.cpu, cap.cpu)
        wall_ratios.append(ow)
        cpu_ratios.append(oc)
        raw.append({
            "rep": rep,
            "baseline_wall_s": round(base.wall, 3),
            "baseline_user_s": round(base.user, 3),
            "baseline_sys_s": round(base.sys, 3),
            "baseline_cpu_s": round(base.cpu, 3),
            "capture_wall_s": round(cap.wall, 3),
            "capture_user_s": round(cap.user, 3),
            "capture_sys_s": round(cap.sys, 3),
            "capture_cpu_s": round(cap.cpu, 3),
            "overhead_wall_pct": None if ow is None else round(ow, 2),
            "overhead_cpu_pct": None if oc is None else round(oc, 2),
        })
        log(f"    rep {rep}/{reps}: "
            f"wall base={base.wall:.3f}s cap={cap.wall:.3f}s -> {_fmt_pct(ow)}"
            f" | cpu base={base.cpu:.3f}s cap={cap.cpu:.3f}s -> {_fmt_pct(oc)}")

    def med(key):
        return median([r[key] for r in raw])

    return {
        "raw": raw,
        "reps": reps,
        "overhead_wall_pct": median(wall_ratios),
        "overhead_wall_stddev_pct": stddev(wall_ratios),
        "overhead_cpu_pct": median(cpu_ratios),
        "overhead_cpu_stddev_pct": stddev(cpu_ratios),
        "baseline_wall_s": med("baseline_wall_s"),
        "capture_wall_s": med("capture_wall_s"),
        "baseline_cpu_s": med("baseline_cpu_s"),
        "capture_cpu_s": med("capture_cpu_s"),
    }


def capture_window(workload, loader, bpf_type, *, rounds=1, warmups=1,
                   settle_s=3, drain_s=5):
    """Phase B: one clean capture window for the secondary metrics, separate
    from the overhead reps (the macro benchmark's graph-capture phase). The
    loader truncates its trace log on start, so the window owns the whole
    file; run_cnt is read BEFORE stopping the loader (the programs unload with
    it) and the trace log is complete only AFTER stop() flushes it. Returns
    the summed run_cnt; the caller counts the trace log."""
    for _ in range(warmups):
        sh(workload)
    loader.start()
    time.sleep(settle_s)
    for _ in range(rounds):
        sh(workload)
    time.sleep(drain_s)  # let the perf-buffer poll loop drain into the log
    run_cnt = bpf_run_count(bpf_type)
    loader.stop()
    return run_cnt


def write_csv(path, rows, fieldnames):
    """(Re)write a results CSV — one run, one file, like the old drivers."""
    import csv
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
