#!/bin/bash
# Generates provenance graphs with CamFlow, ConProv and ProvBPF for three
# activity contexts (file, network, process) driven by eAudit's workload scripts
# (github.com/seclab-stonybrook/eaudit, eval/ — run_pm / run_shbm / run_httperf,
# bundled under workloads/eaudit/) but configured to match benchmark-program-type/
# benchmark.sh: single-threaded (-t 1), postmark via pm-config.sm at that dir's
# postmark.c defaults (100000 transactions), shbm exec'ing /bin/echo 50000 times,
# and httperf opening 50000 connections (--num-conns) against the VM's nginx — and
# records, per tool and per context:
#
#   * the execution-duration overhead of running the activity context with the
#     tool's provenance capture enabled vs. disabled, measured the way the eAudit
#     evaluation does (github.com/seclab-stonybrook/eaudit, eval/bmrun): the
#     workload is timed with the shell `time`, baseline (capture OFF) and capture
#     (capture ON) are timed BACK TO BACK within each of OH_REPS repetitions so
#     drift cancels in their ratio, and the reported overhead is the MEDIAN of
#     the per-rep ratios — far steadier across runs than the old perf-stat of two
#     temporally separated blocks (which drifted negative). TWO overheads are
#     recorded per rep: WALL-CLOCK (`real`) and CPU TIME (`user`+`sys` as reported
#     by the OS via the shell's getrusage-backed `time` builtin). The CPU figure
#     covers the workload's own process tree only (see remote_time in lib.sh), so
#     it isolates the capture cost paid INLINE in the workload's execution (LSM
#     hooks, BPF programs, audit record generation in syscall context), while
#     wall-clock additionally reflects asynchronous capture-consumer interference
#     (and, for the network context, the server side: nginx is a daemon whose CPU
#     is outside the timed tree), and
#   * the number of nodes and edges of the captured provenance graph, plus the
#     observed count of a per-context "witness" relation whose ground-truth
#     occurrence is known from the workload — used to estimate log loss, and
#   * the capture tool's memory (RAM) footprint, sampled once a second on the VM
#     while capture is ON: the systemd service cgroup's MemoryCurrent for the
#     provenance systems (camflow/conprov/provbpf), or the summed RSS of the
#     capture process tree for SPADE and eAudit (see workloads/mem_sampler.sh).
#
# Results are written to results/{overhead,graph_size,memory}.csv, and the raw
# graphs to results/graphs/. Plot them with `python3 plot.py` (the third panel,
# a per-tool box plot of memory use, is drawn when memory.csv is present).
#
# Prerequisites: one VM per tool, aliased by tool name in your ~/.ssh/config
# (ssh camflow / ssh conprov / ssh provbpf / ssh eaudit / ssh spade / ssh auditd /
# ssh lttng), each a libvirt domain (see TOOL_DOMAIN in lib.sh) with the
# corresponding provenance/audit system installed (see README; auditd needs no
# install — the stock Linux Audit daemon, controlled via `service auditd
# start|stop`; lttng needs lttng-tools + babeltrace2). By default each tool's VM is
# powered ON via
# virsh before its run and OFF after, so only one VM is resident at a time; pass
# --no-power (or MANAGE_VMS=0) to leave VM power alone (the VMs must then already
# be up). `gcc`, `python3`, and (for the network context) `httperf` + `nginx` are
# installed on the VMs on demand.
#
# Usage: sudo -E bash ./benchmark.sh [-c CTX[,CTX...]] [-t N[,N...]] [--no-power] [tool ...]
#
#   tool ...     one or more of: camflow conprov provbpf eaudit spade auditd lttng (default: all).
#                Each runs on its own VM; list several to sweep several VMs in turn.
#   -c, --context  which activity context(s) to run (default: all). Name them by
#                  context (file, network, process) or by workload alias
#                  (postmark, httperf, shbm); repeat -c or comma-separate to pick
#                  several.
#   -t, --threads  comma-separated parallel-task counts to sweep (default: 1, so the
#                  workloads run single-threaded like benchmark-program-type) —
#                  eaudit's `n`, the number of concurrent worker processes that
#                  generate the load. The per-task work is scaled 1/n so total work
#                  (and the witness ground truth) is ~constant, isolating how
#                  capture overhead scales with concurrency. `-t 1,2,4,8`
#                  reproduces eaudit's bmrun core sweep.
#   -s, --slowdowns  comma-separated slowdown factors to sweep (default: 1).
#                  Lowers the instantaneous event rate without changing the event
#                  count (so the witness ground truth is constant). With the eaudit
#                  workload port this is honored ONLY for the network context (it
#                  divides the httperf request rate); a factor > 1 on file/process
#                  prints a warning and runs at full speed. Valid factors: 1,2,5,10.
#   --no-power     do NOT power VMs on/off via virsh; assume they are already up.
#
#   sudo -E bash ./benchmark.sh -c shbm camflow      # process context, camflow only
#   sudo -E bash ./benchmark.sh -c file,network      # two contexts, all tools
#   sudo -E bash ./benchmark.sh -c file -s 1,2,5,10 spade   # log-loss vs slowdown
#   sudo -E bash ./benchmark.sh -c process -t 1,2,4,8 eaudit  # overhead vs threads
#   sudo -E bash ./benchmark.sh camflow eaudit spade        # sweep three VMs in turn
set -uo pipefail

MACRO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$MACRO_DIR/.." && pwd)"
source "$MACRO_DIR/lib.sh"

ALL_TOOLS=(camflow conprov provbpf eaudit spade auditd lttng)
ALL_CONTEXTS=(file network process)

# Map a context name or its workload alias to the canonical context name.
canon_context() {
	case "$1" in
	file | postmark) echo file ;;
	network | httperf) echo network ;;
	process | shbm) echo process ;;
	*) return 1 ;;
	esac
}

# Append comma-separated context names/aliases (one -c value) to CONTEXTS.
add_contexts() {
	local item canon
	IFS=',' read -ra _items <<<"$1"
	for item in "${_items[@]}"; do
		if canon=$(canon_context "$item"); then
			CONTEXTS+=("$canon")
		else
			echo "ERROR: unknown context '$item' (expected one of: file/postmark, network/httperf, process/shbm)" >&2
			exit 1
		fi
	done
}

# Append comma-separated slowdown factors (one -s value) to SLOWDOWNS.
add_slowdowns() {
	local item
	IFS=',' read -ra _items <<<"$1"
	for item in "${_items[@]}"; do
		case "$item" in
		1 | 2 | 5 | 10) SLOWDOWNS+=("$item") ;;
		*) echo "ERROR: invalid slowdown '$item' (expected one of: 1, 2, 5, 10)" >&2; exit 1 ;;
		esac
	done
}

# Append comma-separated thread counts (one -t value) to THREADS. Each is the
# number of parallel worker processes the workload runs with — eaudit's `n` (its
# bmrun sweeps n=1,2,4,8). The per-task work is scaled by 1/n (see ctx_iter) so
# the total work, and thus the witness ground truth, is ~constant across n.
add_threads() {
	local item
	IFS=',' read -ra _items <<<"$1"
	for item in "${_items[@]}"; do
		case "$item" in
		'' | *[!0-9]*) echo "ERROR: invalid thread count '$item' (expected a positive integer)" >&2; exit 1 ;;
		0) echo "ERROR: thread count must be >= 1" >&2; exit 1 ;;
		*) THREADS+=("$item") ;;
		esac
	done
}

# Power each tool's VM on/off via virsh by default (see vm_up/vm_down in lib.sh).
# MANAGE_VMS=0 in the environment, or --no-power on the command line, disables it.
MANAGE_VMS="${MANAGE_VMS:-1}"

TOOLS=()
CONTEXTS=()
SLOWDOWNS=()
THREADS=()
while [ $# -gt 0 ]; do
	case "$1" in
	--no-power)
		MANAGE_VMS=0
		shift
		;;
	-c | --context)
		[ $# -ge 2 ] || { echo "ERROR: $1 needs a value" >&2; exit 1; }
		add_contexts "$2"
		shift 2
		;;
	-c=* | --context=*)
		add_contexts "${1#*=}"
		shift
		;;
	-s | --slowdowns)
		[ $# -ge 2 ] || { echo "ERROR: $1 needs a value" >&2; exit 1; }
		add_slowdowns "$2"
		shift 2
		;;
	-s=* | --slowdowns=*)
		add_slowdowns "${1#*=}"
		shift
		;;
	-t | --threads)
		[ $# -ge 2 ] || { echo "ERROR: $1 needs a value" >&2; exit 1; }
		add_threads "$2"
		shift 2
		;;
	-t=* | --threads=*)
		add_threads "${1#*=}"
		shift
		;;
	-*)
		echo "ERROR: unknown option '$1'" >&2
		exit 1
		;;
	*)
		TOOLS+=("$1")
		shift
		;;
	esac
done

[ ${#TOOLS[@]} -eq 0 ] && TOOLS=("${ALL_TOOLS[@]}")
[ ${#CONTEXTS[@]} -eq 0 ] && CONTEXTS=("${ALL_CONTEXTS[@]}")
[ ${#SLOWDOWNS[@]} -eq 0 ] && SLOWDOWNS=(1)
# Default to a single 1-thread point, matching benchmark-program-type (postmark,
# shbm and httperf each run as a single worker there). Pass `-t 1,2,4,8` to sweep
# concurrency the way eaudit's bmrun does.
[ ${#THREADS[@]} -eq 0 ] && THREADS=(1)

# The Phase-A baseline/capture order alternation cancels the second-run-is-faster
# position bias only over PAIRS of reps: with an odd OH_REPS one orientation is in
# the majority and the median inherits its bias instead of cancelling it.
if (( OH_REPS % 2 != 0 )); then
	echo "WARNING: OH_REPS=$OH_REPS is odd — the baseline/capture order alternation only cancels position bias over pairs of reps; use an even OH_REPS (e.g. $((OH_REPS + 1)))." >&2
fi

# Input format for count_graph.py per tool. The provenance systems emit JSONL;
# eAudit/auditd are syscall auditors and LTTng is a kernel tracer (its CTF trace is
# decoded to text by babeltrace2 in transfer_graph) — each is parsed with a
# dedicated mode (each syscall record/event -> one edge, each distinct pid -> one node).
graph_format() {
	case "$1" in
	eaudit) echo "eaudit" ;;
	auditd) echo "auditd" ;;
	lttng) echo "lttng" ;;
	*) echo "json" ;;
	esac
}

# ----------------------------------------------------------------------------
# Workload settings — eAudit's OWN workload scripts (workloads/eaudit/run_{pm,shbm,
# httperf}) driven at the SAME configurations as benchmark-program-type/benchmark.sh
# (not eaudit's eval/bmrun settings): postmark with pm-config.sm matching that
# directory's postmark.c defaults (100000 transactions, 500 files, 512-byte files,
# no subdirs), shbm exec'ing /bin/echo 50000 times, and httperf opening 50000
# connections (--num-conns). They run single-threaded by default (-t 1), matching
# benchmark-program-type. The per-task loop counts are bmrun's (bmark_loops+n/2)/n =
# round(bmark_loops/n), so a thread sweep (-t 1,2,4,8) still splits the same total
# work across n workers. The scripts time themselves with the shell `time`; the
# harness wraps them and uses the outer wall-clock.
# ----------------------------------------------------------------------------
# `bmark_loops` (total work units) per context, set to benchmark-program-type's
# workload configs (one postmark run, 50000 /bin/echo execs, 50000 httperf
# connections). The number of parallel worker tasks (eaudit's `n`, our -t/--threads)
# is swept by the harness; the per-task loop count is scaled to (bmark_loops+n/2)/n =
# round(bmark_loops/n) so the TOTAL work (and the witness ground truth) stays
# ~constant across thread counts and only the concurrency changes. At the default
# -t 1 each is run by a single worker (round(bmark_loops/1) == bmark_loops).
declare -A BMARK_LOOPS=(
	[file]=1        # postmark runs in total       (one run of 100000 transactions, like benchmark-program-type)
	[network]=50000 # httperf connections in total (benchmark-program-type: --num-conns 50000)
	[process]=50000 # /bin/echo execs in total      (benchmark-program-type shbm.sh: iter=50000)
)
# ctx_iter <ctx> <threads>: per-task loop count = round(bmark_loops / threads).
ctx_iter() { echo $(( (${BMARK_LOOPS[$1]} + $2 / 2) / $2 )); }

# pm-config.sm sets `transactions` (one file 'open' per transaction is the file
# witness); keep in sync with workloads/eaudit/postmark/pm-config.sm if you edit it.
# 100000 matches benchmark-program-type's postmark.c default (transactions=100000).
PM_TRANSACTIONS="${PM_TRANSACTIONS:-100000}"
# network: base httperf request rate (conn/s) per client used by the slowdown sweep
# (rate = NET_RATE_DEFAULT / slowdown). At slowdown=1 NO rate cap is applied so the
# default run matches benchmark-program-type (httperf --num-conns with no --rate,
# i.e. as fast as possible); see net_rate below.
NET_RATE_DEFAULT="${NET_RATE_DEFAULT:-50}"
# network: port nginx serves uris.txt content on. Default 80 (eaudit uses 81): the
# stock Fedora nginx already listens on :80 with root $NET_DOCROOT, and :80 is
# pre-labelled http_port_t, so we need no custom server block or SELinux port
# labelling. Override NET_PORT only if you also point nginx at that port yourself.
NET_PORT="${NET_PORT:-80}"
# network: loopback retransmit floor (rto_min) applied to the 127.0.0.1 host route
# before each network run. CamFlow's socket LSM hook (while capture is enabled)
# silently drops the FIRST inbound data packet of every new TCP connection, so the
# client only delivers its GET via an RTO retransmit. At the kernel default
# TCP_RTO_MIN (~200ms) that is ~8 conn/s — a ~1.7h, effectively-hung crawl over the
# 50000-conn workload. We lower rto_min so the retransmit fires sooner: at 5ms the
# 50000-conn run was still observed at ~67 conn/s (~15ms/conn -> ~750s, several
# RTO ticks per conn), so the default is now 1ms to shorten recovery further toward
# the rto_min floor and keep the network context to minutes. It is a no-op for the
# other tools (they drop no packets, so the RTO never fires), so it is set uniformly
# for every tool to keep the loopback timing environment identical. NOTE: this makes
# the measured network overhead a LOWER BOUND on the real-world (200ms-RTO) impact of
# CamFlow's packet drop. Must target the /32 host route — the broader 127.0.0.0/8
# route is shadowed by it for 127.0.0.1 (confirm with `ip route get 127.0.0.1`, which
# also prints the effective rto_min). Set NET_RTO_MIN= (empty) to skip.
NET_RTO_MIN="${NET_RTO_MIN:-1ms}"

# witness_ground_truth <ctx> <threads>: number of witness events the workload
# produces in ONE run at this thread count. Which relation/syscall IS the witness
# is defined in count_graph.py (CONTEXT_WITNESS), selected via `--context`:
#   file    -> 'open'   ~ one per postmark transaction: threads x iter x PM_TRANSACTIONS
#   network -> 'accept' ~ one per TCP connection. NOTE: the driver overrides this
#              with the connection count httperf actually reports (network_ground
#              truth); this threads x iter value is only a FALLBACK when that log is
#              unavailable, and over-counts (httperf reuses one keepalive connection
#              per multi-request session, so connections << sessions).
#   process -> 'clone'  ~ one per /bin/echo exec: threads x iter
# (threads x iter ~ bmark_loops, modulo the round(); eAudit emits several clone
# records per fork, so its process witness over-counts and the loss fraction
# clamps to 0 — the intended near-lossless result.) The graph is captured over
# $GRAPH_ROUNDS runs, so the recorded ground truth is this times $GRAPH_ROUNDS.
witness_ground_truth() {
	local ctx="$1" threads="$2" iter
	iter=$(ctx_iter "$ctx" "$threads")
	case "$ctx" in
	file) echo $(( threads * iter * PM_TRANSACTIONS )) ;;
	*)    echo $(( threads * iter )) ;;
	esac
}

# Untimed warmup runs before each measured phase. The file (postmark) workload is
# page-cache sensitive, so it warms a few times to reach a stable plateau before
# measuring; the fork/socket workloads stabilize in one run.
declare -A WARMUP_RUNS=(
	[file]=1
	[network]=1
	[process]=1
)

# Per-context default for OH_WORK_REPS (workload runs timed together as one
# measurement) when OH_WORK_REPS is not set in the environment. The network/process
# workloads are already large (each run is several to tens of seconds), so a single
# run per timed measurement is plenty. The file (postmark) workload is far shorter
# (~1.5 s/run), so its overhead signal is swamped by per-run wall-clock jitter
# (single reps swing from negative to >+100%); batch 10 postmark runs back-to-back
# into one timed measurement so the capture cost dominates the jitter. Override
# OH_WORK_REPS to force a value for all.
declare -A OH_WORK_REPS_DEFAULT=(
	[file]=10
	[network]=1
	[process]=1
)

# ----------------------------------------------------------------------------
# Slowdown sweep. The ported eaudit workloads have no per-event delay hook, so the
# sweep is honored only for the network context (by lowering the httperf request
# rate, rate = NET_RATE_DEFAULT / factor). For file/process a factor > 1 is a
# no-op (a warning is printed) — re-introduce eaudit's comparison/{shbm_delay,
# postmark_delay} variants if you need a file/process slowdown sweep.
net_rate() {           # network: httperf conn/s per client = NET_RATE_DEFAULT / factor
	# slowdown=1 -> empty (no --rate): run flat-out like benchmark-program-type.
	[ "$1" = 1 ] && { echo ""; return; }
	echo $(( NET_RATE_DEFAULT / $1 ))
}

# EAUDIT_REMOTE: where the eaudit workload bundle (workloads/eaudit/) is unpacked
# on each VM. NET_DOCROOT: nginx docroot for the httperf content (nginx's default
# root, already SELinux-labelled httpd_sys_content_t, so we avoid port/label fuss).
EAUDIT_REMOTE="${EAUDIT_REMOTE:-/root/macro-eaudit}"
NET_DOCROOT="${NET_DOCROOT:-/usr/share/nginx/html}"

# push_eaudit_bundle <vm>: (re)deploy workloads/eaudit/ to $EAUDIT_REMOTE on the
# VM. The bundle holds eaudit's own run_{pm,shbm,httperf} scripts plus their
# postmark source/config and httperf/uris.txt, copied verbatim from eaudit/eval.
push_eaudit_bundle() {
	local vm="$1"
	ssh "$vm" "rm -rf $EAUDIT_REMOTE && mkdir -p $EAUDIT_REMOTE"
	scp -rq "$MACRO_DIR/workloads/eaudit/." "$vm":"$EAUDIT_REMOTE/"
	ssh "$vm" "chmod +x $EAUDIT_REMOTE/run_* $EAUDIT_REMOTE/gen_www.sh 2>/dev/null || true"
}

# ----------------------------------------------------------------------------
# Per-context workload setup on the VM — a port of eaudit/eval. Echoes the bench
# command (an eaudit run_* invocation) on stdout; all diagnostic output from the
# setup steps is routed to stderr so it does not corrupt the captured command in
# `BENCH_CMD=$(setup_workload ...)`. <threads> is the parallel-task count (eaudit's
# n); the per-task loop count is round(bmark_loops/threads) via ctx_iter, so total
# work is ~constant across thread counts. The eaudit workloads have no per-event
# delay hook, so the slowdown sweep is honored only for network (httperf --rate);
# a factor > 1 on file/process prints a warning and runs at full speed.
# ----------------------------------------------------------------------------
setup_workload() {
	local vm="$1" ctx="$2" slowdown="${3:-1}" threads="${4:-8}" iter
	iter=$(ctx_iter "$ctx" "$threads")
	case "$ctx" in
	file)
		# eaudit run_pm: <threads> parallel postmark workers, each running postmark
		# <iter> times against pm-config.sm. Build postmark once up front.
		{
			push_eaudit_bundle "$vm"
			ssh "$vm" "cd $EAUDIT_REMOTE/postmark && make postmark >/dev/null 2>&1" \
				|| { echo "ERROR: postmark build failed on $vm" >&2; return 1; }
			[ "$slowdown" != 1 ] && echo "WARNING: file slowdown not supported by the eaudit workload port — running full speed (slowdown $slowdown ignored)" >&2
		} >&2
		echo "cd $EAUDIT_REMOTE && ./run_pm pm-config.sm $threads $iter"
		;;
	process)
		# eaudit run_shbm: <threads> parallel workers, each exec'ing /bin/echo <iter> times.
		{
			push_eaudit_bundle "$vm"
			[ "$slowdown" != 1 ] && echo "WARNING: process slowdown not supported by the eaudit workload port — running full speed (slowdown $slowdown ignored)" >&2
		} >&2
		echo "cd $EAUDIT_REMOTE && ./run_shbm $threads $iter"
		;;
	network)
		# run_httperf: TASKS parallel httperf clients open --num-conns connections
		# (GET /) against a local nginx — the benchmark-program-type config (50000
		# connections at -t 1), not eaudit's wsesslog session replay. Everything runs
		# ON the VM; the provenance tool captures the server-side accept()/recv()/
		# read()/sendfile() syscalls of the nginx workers. nginx + httperf are
		# installed on demand; the docroot is materialised from uris.txt so nginx has
		# content to serve (original content is offline — see gen_www.sh).
		{
			push_eaudit_bundle "$vm"
			ssh "$vm" "
				# Lower the loopback retransmit floor so CamFlow's first-packet drop is
				# recovered near rto_min instead of the ~200ms kernel default (see NET_RTO_MIN).
				# Must patch the /32 host route in table local — it shadows 127.0.0.0/8 for
				# 127.0.0.1. Non-persistent (reset on reboot), so re-applied every setup.
				if [ -n '$NET_RTO_MIN' ]; then
					ip route change local 127.0.0.1 dev lo table local proto kernel scope host src 127.0.0.1 rto_min $NET_RTO_MIN 2>/dev/null \
						&& echo 'lo rto_min set to $NET_RTO_MIN' \
						|| echo 'WARNING: could not set lo rto_min (network capture may crawl on camflow)' >&2
				fi
				command -v httperf >/dev/null 2>&1 || dnf install -y httperf >/dev/null 2>&1 || yum install -y httperf >/dev/null 2>&1 || { echo 'ERROR: httperf not installed and could not be installed on $vm' >&2; exit 1; }
				command -v nginx   >/dev/null 2>&1 || dnf install -y nginx   >/dev/null 2>&1 || yum install -y nginx   >/dev/null 2>&1 || { echo 'ERROR: nginx not installed and could not be installed on $vm' >&2; exit 1; }
				# Materialise the docroot from uris.txt, fix SELinux labels, (re)start nginx.
				bash $EAUDIT_REMOTE/gen_www.sh $NET_DOCROOT $EAUDIT_REMOTE/httperf/uris.txt
				restorecon -R $NET_DOCROOT 2>/dev/null || true
				systemctl restart nginx 2>/dev/null || { nginx -s stop 2>/dev/null; nginx 2>/dev/null; } || true
				for i in \$(seq 1 30); do
					curl -s -o /dev/null http://localhost:$NET_PORT/content/footer.html && { echo 'nginx up'; exit 0; }
					sleep 0.5
				done
				echo 'ERROR: nginx did not serve on :$NET_PORT' >&2
				exit 1
			" || { echo "network workload setup FAILED on $vm — skipping context" >&2; return 1; }
		} >&2
		# RATE is empty at slowdown=1 (no --rate, flat-out like benchmark-program-type);
		# the slowdown sweep sets RATE = NET_RATE_DEFAULT/slowdown to lower the rate.
		# HTTPERF_OUT makes run_httperf log each client's "Total: connections N ..."
		# so the harness can sum the real accept ground truth (see network_groundtruth).
		echo "cd $EAUDIT_REMOTE && SERVER=localhost PORT=$NET_PORT RATE=$(net_rate "$slowdown") HTTPERF_OUT=$HTTPERF_OUT ./run_httperf $threads $iter"
		;;
	esac
}

teardown_workload() {
	local vm="$1" ctx="$2"
	# Stop nginx after the network context so it isn't left serving on the VM.
	[ "$ctx" = "network" ] && ssh "$vm" 'systemctl stop nginx 2>/dev/null || nginx -s stop 2>/dev/null || pkill -x nginx 2>/dev/null || true'
	return 0
}

# reset_workload <vm> <ctx>: restore identical pre-measurement state so the
# baseline (capture OFF) and capture (capture ON) timed runs start from the same
# filesystem/page-cache conditions. Called before BOTH. Only the file context
# needs it: run_pm mutates persistent FS state and warms the page cache, so
# without an equal reset the second timed run inherits a warmer (faster) cache.
# Must run BEFORE start_capture so its file deletions aren't recorded in the graph.
reset_workload() {
	local vm="$1" ctx="$2"
	[ "$ctx" = "file" ] || return 0
	# Clear the per-task postmark dirs (run_pm makes numbered dirs 0..TASKS-1 inside
	# postmark/, matching the Makefile's `clean` glob) and drop the page cache so
	# each timed run starts cold and warms identically over its warmups.
	ssh "$vm" "
		rm -rf $EAUDIT_REMOTE/postmark/[0-9] $EAUDIT_REMOTE/postmark/[0-9][0-9] 2>/dev/null || true
		sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true
	"
}

# time_phase <tool> <ctx> <cmd> <warmups> <work_reps> <capture:0|1>: run one timed
# measurement through the standard recipe — reset → warmup → quiesce_fs → settle →
# time — and set PHASE_REAL/PHASE_USER/PHASE_SYS to the wall/user/sys seconds. When
# capture=1 the tool's capture is toggled on around the timed run (started after the
# warmup so the warmup is never recorded, stopped after). Baseline and capture go
# through the EXACT same recipe so the only difference between them is capture on/off.
time_phase() {
	local tool="$1" ctx="$2" cmd="$3" warmups="$4" workreps="$5" cap="$6"
	reset_workload "$tool" "$ctx"
	warmup "$tool" "$cmd" "$warmups"
	quiesce_fs "$tool" "$ctx"
	[ "$cap" = 1 ] && start_capture "$tool"
	# settle quiesces the FS/CPU (matching both phases) and, when capturing, lets
	# the capture pipeline spin up (eaudit JIT-compiles its BPF) before timing.
	settle
	remote_time "$tool" "$cmd" "$workreps"
	PHASE_REAL=$T_REAL; PHASE_USER=$T_USER; PHASE_SYS=$T_SYS
	[ "$cap" = 1 ] && stop_capture "$tool"
	return 0
}

# ----------------------------------------------------------------------------
# Result CSVs accumulate across sweeps: every run appends its rows (the header is
# written only when a file doesn't yet exist) so raw and aggregated samples can
# be audited / recomputed across runs without losing earlier data.
# ----------------------------------------------------------------------------
OVERHEAD_CSV="$RESULTS_DIR/overhead.csv"
OVERHEAD_RAW_CSV="$RESULTS_DIR/overhead_raw.csv"
GRAPH_CSV="$RESULTS_DIR/graph_size.csv"
MEMORY_CSV="$RESULTS_DIR/memory.csv"

echo "Macro-benchmark sweep: tools=[${TOOLS[*]}] contexts=[${CONTEXTS[*]}] slowdowns=[${SLOWDOWNS[*]}] threads=[${THREADS[*]}] oh_reps=$OH_REPS graph_rounds=$GRAPH_ROUNDS manage_vms=$MANAGE_VMS"

# When managing VM power, shut the VM currently under test back down if the sweep
# exits early (error or Ctrl-C) so it isn't left running. CURRENT_TOOL is set at
# the top of each tool iteration and cleared once that VM is powered off normally.
CURRENT_TOOL=""
cleanup_vm() {
	[ "$MANAGE_VMS" = 1 ] && [ -n "$CURRENT_TOOL" ] && vm_down "$CURRENT_TOOL" || true
}
trap cleanup_vm EXIT

for tool in "${TOOLS[@]}"; do
	echo
	echo "########## TOOL: $tool ##########"
	if [ "$MANAGE_VMS" = 1 ]; then
		CURRENT_TOOL="$tool"
		vm_up "$tool" || { echo "==> SKIPPING $tool (VM did not come up)" >&2; CURRENT_TOOL=""; continue; }
	fi
	# Make sure no capture is running from a previous (aborted) run.
	stop_capture "$tool" >/dev/null 2>&1 || true

	for ctx in "${CONTEXTS[@]}"; do
		# Inner sweep: same context at each slowdown factor and thread count. The
		# slowdown only changes the event rate (network only); the thread count
		# (eaudit's n) changes how many parallel workers generate the load while the
		# per-task work is scaled 1/n so the total work — and the witness ground
		# truth — stays ~constant, exposing how overhead scales with concurrency.
		for slowdown in "${SLOWDOWNS[@]}"; do
		for threads in "${THREADS[@]}"; do
			echo
			echo "===== $tool / $ctx / slowdown=${slowdown}x / threads=${threads} ====="

			echo "--- setup workload ---"
			if ! BENCH_CMD=$(setup_workload "$tool" "$ctx" "$slowdown" "$threads"); then
				echo "==> SKIPPING $tool/$ctx/${slowdown}x/${threads}t (workload setup failed)" >&2
				continue
			fi
			echo "bench cmd: $BENCH_CMD"

			# All workloads (including httperf against the VM's own localhost server)
			# run on the VM, timed with the shell `time` there. Each timed run is
			# preceded by the same reset + warmup so the only difference between the
			# baseline and capture timings is whether capture is on.
			WARMUPS="${WARMUP_RUNS[$ctx]:-1}"
			# Workload runs timed together as one measurement (env override wins, else
			# the per-context default that keeps each timed run long enough to be stable).
			WR="${OH_WORK_REPS:-${OH_WORK_REPS_DEFAULT[$ctx]:-1}}"

			# ================= Phase A: execution overhead (eaudit/eval) =========
			# eaudit/eval/bmrun methodology: time the workload's WALL-CLOCK, and pair
			# the baseline (capture OFF) and capture (capture ON) timings within each
			# repetition so any slow drift in VM/cache/scheduler state cancels in the
			# per-rep ratio. Repeat OH_REPS times and report the MEDIAN ratio; the old
			# perf-stat of two temporally separated blocks drifted (sometimes negative)
			# because nothing tied a baseline sample to the capture sample it was
			# differenced against. Each timed run is OH_WORK_REPS workload executions
			# back-to-back (raise OH_WORK_REPS for contexts whose single run is too
			# short to time stably). No graph/memory here — that is Phase B's one clean
			# capture window — so capture is toggled per rep purely to time its cost.
			echo "--- overhead: $OH_REPS paired reps, x${WR} work/timed-run ---"
			RATIOS=()      # per-rep wall-clock overhead %; the reported figure is their median
			CPU_RATIOS=()  # per-rep CPU-time (user+sys) overhead %; reported alongside
			B_WALLS=(); C_WALLS=(); B_CPUS=(); C_CPUS=()
			for rep in $(seq 1 "$OH_REPS"); do
				# Both the baseline (capture OFF) and capture (capture ON) timed runs
				# go through the SAME recipe (see time_phase), so the only difference
				# between them is whether capture is on. CRUCIAL: we ALTERNATE which one
				# is measured first each rep. Within a rep the second measurement tends
				# to run faster from monotonic warming that survives the guest's
				# drop_caches — the HOST's page cache for the VM disk image, and CPU
				# turbo/governor ramp-up — so if baseline were always first, capture
				# would always be the faster, second run and the overhead would read
				# systematically negative. Alternating makes capture first on even reps
				# and baseline first on odd ones, so that position bias cancels in the
				# median across reps instead of masquerading as (negative) overhead.
				if (( rep % 2 == 1 )); then
					time_phase "$tool" "$ctx" "$BENCH_CMD" "$WARMUPS" "$WR" 0
					B_REAL=$PHASE_REAL; B_USER=$PHASE_USER; B_SYS=$PHASE_SYS
					settle
					time_phase "$tool" "$ctx" "$BENCH_CMD" "$WARMUPS" "$WR" 1
					C_REAL=$PHASE_REAL; C_USER=$PHASE_USER; C_SYS=$PHASE_SYS
				else
					time_phase "$tool" "$ctx" "$BENCH_CMD" "$WARMUPS" "$WR" 1
					C_REAL=$PHASE_REAL; C_USER=$PHASE_USER; C_SYS=$PHASE_SYS
					settle
					time_phase "$tool" "$ctx" "$BENCH_CMD" "$WARMUPS" "$WR" 0
					B_REAL=$PHASE_REAL; B_USER=$PHASE_USER; B_SYS=$PHASE_SYS
				fi

				# CPU time = user + sys of the timed group, i.e. the OS's getrusage
				# accounting of the workload's (reaped) process tree — see remote_time.
				B_CPU=$(awk "BEGIN { printf \"%.3f\", $B_USER + $B_SYS }")
				C_CPU=$(awk "BEGIN { printf \"%.3f\", $C_USER + $C_SYS }")
				R=$(overhead_pct "$B_REAL" "$C_REAL")
				R_CPU=$(overhead_pct "$B_CPU" "$C_CPU")
				echo "    rep $rep/$OH_REPS: wall base=${B_REAL}s cap=${C_REAL}s -> ${R}% | cpu base=${B_CPU}s cap=${C_CPU}s -> ${R_CPU}%"
				RATIOS+=("$R"); B_WALLS+=("$B_REAL"); C_WALLS+=("$C_REAL")
				CPU_RATIOS+=("$R_CPU"); B_CPUS+=("$B_CPU"); C_CPUS+=("$C_CPU")
				# One raw row per rep so the medians can be audited / recomputed offline.
				append_csv "$OVERHEAD_RAW_CSV" \
					"tool,context,slowdown,threads,rep,baseline_wall_s,baseline_user_s,baseline_sys_s,baseline_cpu_s,capture_wall_s,capture_user_s,capture_sys_s,capture_cpu_s,overhead_wall_pct,overhead_cpu_pct" \
					"$tool" "$ctx" "$slowdown" "$threads" "$rep" "$B_REAL" "$B_USER" "$B_SYS" "$B_CPU" "$C_REAL" "$C_USER" "$C_SYS" "$C_CPU" "$R" "$R_CPU"
				settle
			done
			# Median overhead (robust) + the spread across reps as the plot's error
			# bar, for both clocks. NA reps (zero baseline) are excluded from the
			# stats rather than silently parsed as 0 by awk.
			OH=$(printf '%s\n' "${RATIOS[@]}" | grep -v '^NA$' | _median)
			OH_STD=$(printf '%s\n' "${RATIOS[@]}" | grep -v '^NA$' | _stddev)
			OH_CPU=$(printf '%s\n' "${CPU_RATIOS[@]}" | grep -v '^NA$' | _median)
			OH_CPU_STD=$(printf '%s\n' "${CPU_RATIOS[@]}" | grep -v '^NA$' | _stddev)
			B_MED=$(printf '%s\n' "${B_WALLS[@]}" | _median)
			C_MED=$(printf '%s\n' "${C_WALLS[@]}" | _median)
			B_CPU_MED=$(printf '%s\n' "${B_CPUS[@]}" | _median)
			C_CPU_MED=$(printf '%s\n' "${C_CPUS[@]}" | _median)
			# overhead_pct stays the wall-clock figure (plot.py reads it); the CPU-time
			# (user+sys) columns extend the schema after the existing ones.
			append_csv "$OVERHEAD_CSV" \
				"tool,context,slowdown,threads,reps,baseline_wall_s,capture_wall_s,overhead_pct,overhead_stddev_pct,baseline_cpu_s,capture_cpu_s,overhead_cpu_pct,overhead_cpu_stddev_pct" \
				"$tool" "$ctx" "$slowdown" "$threads" "$OH_REPS" "$B_MED" "$C_MED" "$OH" "$OH_STD" "$B_CPU_MED" "$C_CPU_MED" "$OH_CPU" "$OH_CPU_STD"
			echo "==> overhead (median of $OH_REPS reps): wall ${OH}% (+- ${OH_STD}%), cpu ${OH_CPU}% (+- ${OH_CPU_STD}%)"

			# ============ Phase B: graph + witness + capture memory ==============
			# One clean capture window over $GRAPH_ROUNDS workload runs: long enough to
			# give the witness a robust count and the memory sampler several samples.
			echo "--- graph capture: reset + warmup, then capture $GRAPH_ROUNDS round(s) ---"
			reset_workload "$tool" "$ctx"
			warmup "$tool" "$BENCH_CMD" "$WARMUPS"
			quiesce_fs "$tool" "$ctx"
			start_capture "$tool"
			settle
			# Probe the capture tool's RAM use every second for the capture window.
			start_mem_monitor "$tool"
			# network: clear httperf's connection log so it holds ONLY this capture
			# window's runs; we sum it below for the real accept ground truth.
			if [ "$ctx" = network ]; then ssh "$tool" ": > $HTTPERF_OUT" 2>/dev/null || true; fi
			remote_time "$tool" "$BENCH_CMD" "$GRAPH_ROUNDS"

			echo "--- stop memory monitor & record samples ---"
			stop_mem_monitor "$tool"
			# Append one row per memory sample so plot.py can draw a per-tool box
			# plot of the distribution. Skip blanks/non-numeric defensively.
			if [ -n "${MEM_SAMPLES_BYTES:-}" ]; then
				while IFS= read -r mem_b; do
					case "$mem_b" in '' | *[!0-9]*) continue ;; esac
					append_csv "$MEMORY_CSV" \
						"tool,context,slowdown,threads,mem_bytes" \
						"$tool" "$ctx" "$slowdown" "$threads" "$mem_b"
				done <<<"$MEM_SAMPLES_BYTES"
			else
				echo "    WARNING: no memory samples captured for $tool/$ctx/${slowdown}x/${threads}t" >&2
			fi

			echo "--- stop capture & transfer graph ---"
			stop_capture "$tool"
			FORMAT=$(graph_format "$tool")
			case "$FORMAT" in eaudit | auditd) EXT="log" ;; lttng) EXT="txt" ;; *) EXT="jsonl" ;; esac
			# Suffix the graph with the slowdown/thread point so a sweep doesn't
			# overwrite its own graphs; the default point (slowdown=1, threads=1)
			# keeps the bare name.
			SD_SUFFIX=""
			[ "$slowdown" != "1" ] && SD_SUFFIX="${SD_SUFFIX}_sd${slowdown}"
			[ "$threads" != "1" ] && SD_SUFFIX="${SD_SUFFIX}_t${threads}"
			GRAPH="$GRAPHS_DIR/${ctx}_${tool}${SD_SUFFIX}.${EXT}"
			transfer_graph "$tool" "$GRAPH"
			teardown_workload "$tool" "$ctx"

			echo "--- count graph (nodes / edges / witness) ---"
			# count_graph.py owns the witness definition (CONTEXT_WITNESS); we pass it
			# the context and it returns: nodes,edges,witness,<';'-joined relations>.
			COUNTS=$(python3 "$MACRO_DIR/count_graph.py" "$GRAPH" --format "$FORMAT" --context "$ctx" 2>/dev/null)
			# Fall back to zeros if the graph was empty/missing so the sweep continues.
			[ -z "$COUNTS" ] && COUNTS="0,0,0,"
			IFS=, read -r NODES EDGES WITNESS WIT_REL_CSV <<<"$COUNTS"
			NODES=${NODES:-0}; EDGES=${EDGES:-0}; WITNESS=${WITNESS:-0}
			# Ground truth = the witness count the workload is known to produce over the
			# capture window. For file/process it's per-run witness * GRAPH_ROUNDS, which
			# is ~independent of slowdown (the factor stretches time, not event count) and
			# ~independent of threads (the per-task work is scaled 1/n). For NETWORK it is
			# measured directly from httperf's reported connection count (one accept per
			# TCP connection), not assumed: the old threads*iter assumed one connection
			# per session, but httperf reuses a single keepalive connection across a
			# session's requests, so that over-counted and made every tool look lossy.
			# Recording GT per row lets plot.py derive p = 1 - observed/groundtruth.
			if [ "$ctx" = network ]; then
				GT=$(network_groundtruth "$tool")
				if [ -z "$GT" ] || [ "$GT" = 0 ]; then
					echo "    WARNING: no httperf connection count on $tool — falling back to threads*iter ground truth" >&2
					GT=$(( $(witness_ground_truth "$ctx" "$threads") * GRAPH_ROUNDS ))
				fi
			else
				GT=$(( $(witness_ground_truth "$ctx" "$threads") * GRAPH_ROUNDS ))
			fi
			append_csv "$GRAPH_CSV" \
				"tool,context,slowdown,threads,nodes,edges,witness_relation,witness_observed,witness_groundtruth" \
				"$tool" "$ctx" "$slowdown" "$threads" "$NODES" "$EDGES" "$WIT_REL_CSV" "$WITNESS" "$GT"
			echo "==> nodes=$NODES edges=$EDGES witness=$WITNESS/$GT"
		done
		done
	done

	# Done with this tool's VM — power it off before moving to the next one.
	if [ "$MANAGE_VMS" = 1 ]; then
		vm_down "$tool"
		CURRENT_TOOL=""
	fi
done

echo
echo "Done. Results in $RESULTS_DIR/{overhead,overhead_raw,graph_size,memory}.csv"
echo "Generate the figure with:        python3 $MACRO_DIR/plot.py"
