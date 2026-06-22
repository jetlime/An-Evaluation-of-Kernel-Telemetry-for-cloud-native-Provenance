#!/bin/bash
# Shared helpers for the macro-benchmark (Section 5.4).
#
# Each evaluated provenance system (camflow, conprov, provbpf) lives on its own
# VM reachable over SSH under a host alias matching the tool name (e.g.
# `ssh conprov`). These helpers drive an activity context on that VM, toggle the
# tool's capture on/off around a wall-clock `time` measurement (eaudit/eval
# methodology — see remote_time below), pull the resulting provenance graph back,
# and count its nodes/edges/witness relations.
#
# The design mirrors recap-evaluation/{scenarios,load_scenarios}/lib.sh, trimmed
# to the three tools and three activity contexts this benchmark needs.

MACRO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RESULTS_DIR="$MACRO_DIR/results"
GRAPHS_DIR="$RESULTS_DIR/graphs"
mkdir -p "$RESULTS_DIR" "$GRAPHS_DIR"

# ----------------------------------------------------------------------------
# Overhead measurement (eaudit/eval methodology — see eval/bmrun upstream).
# ----------------------------------------------------------------------------
# We measure execution overhead the way the eAudit evaluation does: time the
# workload's WALL-CLOCK with the shell's `time` builtin, and within EACH
# repetition take the baseline (capture OFF) and capture (capture ON) timings
# BACK TO BACK so slow drift in VM/cache/scheduler state cancels in their ratio;
# repeat OH_REPS times and report the MEDIAN overhead. This replaced an earlier
# `perf stat -r N` of two temporally separated blocks, whose between-block drift
# produced unstable — sometimes negative — overheads across runs.
#
# OH_REPS         paired baseline/capture repetitions; the reported overhead is
#                 the median of their per-rep ratios (robust to the odd outlier).
#                 Keep it EVEN: benchmark.sh alternates which of baseline/capture
#                 is timed first each rep, and that position-bias cancellation
#                 only balances out over pairs of reps (an odd count leaves one
#                 orientation in the majority, and the median inherits its bias).
# OH_WORK_REPS    times the workload is run back-to-back INSIDE one timed region.
#                 eAudit's robustness comes from timing a large amount of work so
#                 per-run noise (and any residual warming bias) is a tiny fraction
#                 of the wall-clock — essential to resolve a low-overhead tool like
#                 eAudit above the jitter of a ~1.5s single run. Left empty here it
#                 falls back to a per-context default (see OH_WORK_REPS_DEFAULT in
#                 benchmark.sh: long for the short file/process workloads, small for
#                 the already-long network one); set it to force one value for all.
# GRAPH_ROUNDS    workload runs during the single clean capture window used to
#                 populate the provenance graph (and sample capture memory). The
#                 witness ground truth scales with it (WITNESS_PER_ROUND x rounds).
OH_REPS="${OH_REPS:-10}"
OH_WORK_REPS="${OH_WORK_REPS:-}"
GRAPH_ROUNDS="${GRAPH_ROUNDS:-1}"
# Seconds to settle between phases so the capture pipeline drains.
SETTLE_SECS="${SETTLE_SECS:-15}"
# Where camflowd writes the provenance JSON on the camflow VM. This is set by
# camflowd's config (/etc/camflowd.ini, "output ="); override if yours differs.
CAMFLOW_LOG="${CAMFLOW_LOG:-/tmp/audit.log}"

# eAudit is a two-stage syscall auditor: `ecapd` captures syscalls into a binary
# file, then the offline `eaudit -I <cap> -P <print>` parser renders them as a
# readable syscall log we count. These are the capture-stage options (mirroring
# eval/bmrun's "prevention" defaults: hybrid idle flushing -A3, 670us cache time,
# 1.6KB/cpu buffer, 16MB ring) and where its files live on the eaudit VM.
EAUDIT_DIR="${EAUDIT_DIR:-/root/eaudit}"
EAUDIT_CAP="${EAUDIT_CAP:-/tmp/macro_eaudit.cap}"
EAUDIT_PRINT="${EAUDIT_PRINT:-/tmp/macro_eaudit.print}"
EAUDIT_PY_OPTS="${EAUDIT_PY_OPTS:--s -v2 -b 1.6 -r 16 -w 8 -A 3 -t 670000}"
EAUDIT_FLUSH="${EAUDIT_FLUSH:-0.002}"
# Where ecapd's stdout/stderr is redirected on the VM. ecapd JIT-compiles and
# attaches its BPF programs (~20-25s on these VMs) and only THEN starts logging;
# the C consumer prints "Cache flushing thread running" to this log immediately
# before userspace flips the kernel log level to "log everything". start_capture
# polls for that line as a readiness signal — a fixed settle is NOT enough (the
# short file/process workloads finish inside the JIT window, so an unsynced
# capture sees only post-workload background noise: a near-empty graph).
EAUDIT_AG_LOG="${EAUDIT_AG_LOG:-/tmp/macro_eaudit.ag}"
EAUDIT_READY_MARK="${EAUDIT_READY_MARK:-Cache flushing thread running}"
EAUDIT_READY_POLLS="${EAUDIT_READY_POLLS:-90}"  # ~90s cap to reach "logging on"

# SPADE (ssh spade, /root/SPADE): a persistently-running Java daemon (spade.core
# .Kernel) driven by `./bin/spade control`, an interactive controller that reads
# commands on stdin — so we pipe them. Capture is toggled by adding/removing the
# Audit reporter + JSON storage, NOT by restarting the daemon (its JVM is slow to
# come up). The JSON storage buffers records and writes its closing "]" only on
# `remove storage`, so the graph is complete only after stop_capture flushes it.
#
# Whole-system capture: the Audit reporter ALWAYS filters by uid — its default
# IGNOREs the SPADE user (=> '-F uid!=0', dropping all root activity, i.e. our
# whole root-run workload), and its only alternative (user=X) is '-F uid=X'.
# Neither captures every user, and SPADE has no "all users" option. So after the
# reporter installs its rules we strip the '-F uid' field from them (see
# start_capture), keeping the '-F pid!=' self-exclusions that prevent an audit
# feedback loop from SPADE's own writes. The bridge reads from auditd regardless
# of the loaded rules, so editing them in place takes effect on the live capture.
SPADE_DIR="${SPADE_DIR:-/root/SPADE}"
SPADE_JSON="${SPADE_JSON:-/tmp/provenance.json}"

# auditd (ssh auditd): the Linux Audit daemon — the kernel audit subsystem with
# auditd as the userspace consumer that writes records to $AUDITD_LOG. Controlled
# via `service auditd start|stop`; syscall rules are loaded with auditctl. Capture
# ON = auditd running with whole-system syscall rules; OFF (stop_capture) removes
# the rules and stops the daemon so the kernel does no per-syscall work. Two
# wrinkles handled in start_capture:
#   * The stock conf rotates at max_log_file=8 MB (ROTATE), which would DISCARD the
#     bulk of a heavy syscall window; we flip max_log_file_action to IGNORE so the
#     whole window lands in one growing file we read in full (original conf kept in
#     ${AUDITD_CONF}.macro.bak).
#   * Under `-S all` auditd's OWN syscalls (log writes, netlink) are themselves
#     audited and feed back, so we exclude the daemon by exe with `never` rules
#     ordered before the catch-all (first match wins in the exit filter).
# The log is ENRICHED (each SYSCALL record carries the resolved "SYSCALL=<name>"
# field), so count_graph.py --format auditd reads syscall names directly.
AUDITD_LOG="${AUDITD_LOG:-/var/log/audit/audit.log}"
AUDITD_CONF="${AUDITD_CONF:-/etc/audit/auditd.conf}"

# LTTng (ssh lttng): a kernel tracer driven by the `lttng` CLI against a session
# daemon (lttng-sessiond). Capture = create a recording session, enable all kernel
# syscalls (+ a pid context so we can count distinct processes) and start it; OFF =
# stop the session (which flushes its ring buffers to the on-disk CTF trace). The
# trace is binary CTF; transfer_graph decodes it to text with babeltrace2 and
# count_graph.py reads that with --format lttng. Two wrinkles handled below:
#   * LTTng 2.15 defaults to CTF 2, but the VM's babeltrace2 2.0.x only reads CTF
#     1.8 — so the session is created with --trace-format=ctf-1.8.
#   * $LTTNG_TRACE_DIR is on DISK (/var/tmp, on the root LV — the VM's / was grown to
#     ~34 GiB for this), NOT tmpfs: a whole-system syscall trace is large, and the
#     VM is RAM-tight, so the CTF trace must not live in RAM. We also never write the
#     (large) DECODED text on the VM — babeltrace2 runs there and its stdout is
#     STREAMED back over ssh into the local graph file (so the binary trace + a text
#     copy don't both sit on the VM). The CTF trace's loss mode is LTTng's default
#     "discard newest" — events are dropped (not blocked) when a buffer fills, which
#     is the log loss the witness already measures.
LTTNG_SESSION="${LTTNG_SESSION:-macro-lttng}"
LTTNG_TRACE_DIR="${LTTNG_TRACE_DIR:-/var/tmp/macro-lttng-trace}"

# Where run_httperf appends each client's one-line "Total: connections N ..."
# summary during the network capture window. network_groundtruth sums the
# connection counts in it to get the real server-side accept ground truth (one
# accept per TCP connection) — see network_groundtruth and benchmark.sh's network
# witness handling. Lives in tmpfs (RAM) on the VM; truncated before each window.
HTTPERF_OUT="${HTTPERF_OUT:-/tmp/macro_httperf.out}"

# Is the SPADE daemon actually accepting control connections? `./bin/spade status`
# CANNOT be trusted: its is_spade_running() does `ps aux | grep -q "$pid"`, an
# unanchored whole-line match against the recorded pid, so it reports "Running"
# off ANY unrelated process whose ps line merely contains that number — even when
# the JVM is long dead and its pid file is stale. We instead probe the control
# interface directly and require a POSITIVE result: a real control round-trip
# prints the "SPADE <ver> Control Client" banner. There are three observable
# states, and the banner is the only reliable discriminator:
#   * healthy + ready  -> "SPADE 3.0 Control Client" (banner)         => alive
#   * JVM up, not ready -> "Unable to set up ... Connection refused"  => not yet
#   * JVM dead          -> "SPADE is not running"                     => dead
# The old check (absence of "Unable to set up") FALSELY reported a dead JVM as
# alive, because the dead-JVM message is "SPADE is not running" — it never
# contains "Unable to set up". start_capture then skipped the restart and the
# whole capture silently no-oped: no reporter rules (empty graph) and no Kernel
# process for the memory sampler (0 samples). Matching the banner avoids both
# false positives (dead JVM) and is the correct gate for the post-restart wait
# loop too (it stays "not ready" until the control socket actually answers). A
# timeout bounds a hung control client so a half-dead JVM can't stall the probe.
# Returns 0 (alive) / 1 (dead). The pipe's exit status is the grep's (the control
# client's own rc is irrelevant — it returns 0 even when it can't connect).
spade_control_alive() {
	local vm="$1"
	ssh "$vm" "cd $SPADE_DIR && printf 'exit\n' | timeout 15 ./bin/spade control 2>&1" \
		| grep -q 'Control Client'
}

# ----------------------------------------------------------------------------
# VM power management (libvirt / virsh)
# ----------------------------------------------------------------------------
# Each tool lives on its own libvirt domain; benchmark.sh powers a tool's VM on
# before its run and off after (so only one heavy provenance VM is resident at a
# time). The sweep runs as root (sudo), whose default virsh connection is
# qemu:///system — where these domains live — so a bare `virsh` works; override
# the whole command via VIRSH (e.g. VIRSH='virsh -c qemu:///system') if needed.
VIRSH="${VIRSH:-virsh}"
# How long (in ~5s polls) to wait for a started guest to accept SSH, and for a
# shutting-down guest to actually stop, before giving up / forcing off.
VM_BOOT_POLLS="${VM_BOOT_POLLS:-60}"      # ~5 min
VM_SHUTDOWN_POLLS="${VM_SHUTDOWN_POLLS:-40}"  # ~3.3 min

# Explicit tool -> libvirt domain map (authoritative). The domains follow a
# `<distro>_<tool>` naming convention, so vm_domain falls back to discovering a
# domain whose name ends in `_<tool>` when a tool is not listed here.
declare -A TOOL_DOMAIN=(
	[camflow]=fedora_35_camflow
	[provbpf]=fedora_35_provbpf
	[conprov]=fedora_36_conprov
	[eaudit]=fedora_36_eaudit
	[spade]=fedora_36_spade
	[auditd]=fedora_36_auditd
	[lttng]=fedora_36_LTTNg
)

# vm_domain <tool>: print the libvirt domain for a tool (map first, then a
# `_<tool>`-suffix match against the known domains). Empty + nonzero if none.
vm_domain() {
	local tool="$1" dom
	dom="${TOOL_DOMAIN[$tool]:-}"
	if [ -z "$dom" ]; then
		dom=$($VIRSH list --all --name 2>/dev/null | grep -E "_${tool}\$" | head -1)
	fi
	[ -n "$dom" ] && { printf '%s\n' "$dom"; return 0; }
	return 1
}

# vm_up <tool>: ensure the tool's VM is running and SSH-reachable. Starts the
# domain if it is not already running, then polls SSH until the guest answers
# (boot + sshd take time). Returns nonzero if the domain is unknown, fails to
# start, or never becomes reachable.
vm_up() {
	local tool="$1" dom
	dom=$(vm_domain "$tool") || { echo "ERROR: no libvirt domain for tool '$tool'" >&2; return 1; }
	if [ "$($VIRSH domstate "$dom" 2>/dev/null)" = "running" ]; then
		echo "    [vm] domain $dom already running"
	else
		echo "    [vm] starting domain $dom ..."
		$VIRSH start "$dom" >/dev/null 2>&1 || { echo "ERROR: 'virsh start $dom' failed" >&2; return 1; }
	fi
	echo "    [vm] waiting for ssh on '$tool' ..."
	local i
	for i in $(seq 1 "$VM_BOOT_POLLS"); do
		if ssh -o ConnectTimeout=5 -o BatchMode=yes "$tool" true 2>/dev/null; then
			echo "    [vm] '$tool' reachable"
			return 0
		fi
		sleep 5
	done
	echo "ERROR: '$tool' ($dom) not SSH-reachable after boot wait" >&2
	return 1
}

# vm_down <tool>: gracefully shut the tool's VM down (ACPI) and wait for it to
# stop, so its RAM/CPU is freed before the next VM boots. Forces it off
# (`virsh destroy`) if it does not stop within VM_SHUTDOWN_POLLS. No-op if the
# domain is unknown or already off.
vm_down() {
	local tool="$1" dom
	dom=$(vm_domain "$tool") || return 0
	[ "$($VIRSH domstate "$dom" 2>/dev/null)" = "running" ] || { echo "    [vm] domain $dom already off"; return 0; }
	echo "    [vm] shutting down domain $dom ..."
	$VIRSH shutdown "$dom" >/dev/null 2>&1 || true
	local i
	for i in $(seq 1 "$VM_SHUTDOWN_POLLS"); do
		[ "$($VIRSH domstate "$dom" 2>/dev/null)" != "running" ] && { echo "    [vm] domain $dom off"; return 0; }
		sleep 5
	done
	echo "    [vm] $dom did not shut down gracefully — forcing off" >&2
	$VIRSH destroy "$dom" >/dev/null 2>&1 || true
}

settle() {
	local secs="${1:-$SETTLE_SECS}"
	echo "    ... settling ${secs}s ..."
	sleep "$secs"
}

# quiesce_fs <vm> <ctx>: flush dirty page-cache writeback so a timed run is not
# skewed by writeback still draining from the preceding warmup. Only the file
# (postmark) context writes to disk; no-op otherwise. CRUCIAL for a fair overhead
# ratio: the baseline (capture OFF) and capture (capture ON) timed runs must both
# start from an identically quiesced filesystem — otherwise the baseline, which is
# timed right after its warmup's writeback burst, reads systematically SLOWER than
# the capture run (which we let settle first), and the overhead comes out negative.
quiesce_fs() {
	local vm="$1" ctx="$2"
	[ "$ctx" = "file" ] || return 0
	ssh "$vm" 'sync' 2>/dev/null || true
}

# ----------------------------------------------------------------------------
# Capture-tool memory sampling
# ----------------------------------------------------------------------------
# Seconds between memory samples taken on the VM while capture is ON.
MEM_INTERVAL="${MEM_INTERVAL:-1}"
# Where the VM-side sampler writes its samples.
MEM_SAMPLES_LOG="${MEM_SAMPLES_LOG:-/tmp/macro_mem_samples.log}"

# pkill pattern that matches the running sampler but NOT the ssh shell issuing
# the pkill — the '[s]' bracket makes the regex match "/tmp/macro_mem_sampler.sh"
# while the literal text in the pkill shell's own argv
# ("/tmp/macro_mem_[s]ampler.sh") does not (the same self-exclusion trick
# start_capture uses for '[e]auditd.py'). CRUCIAL: a pkill with this pattern must
# never share a shell with the un-bracketed real path "/tmp/macro_mem_sampler.sh"
# (e.g. the setsid launch line) — that un-bracketed copy in the shell's argv WOULD
# match, so pkill would SIGKILL its own session before the sampler launches. Hence
# the cleanup pkill and the launch run in two separate ssh calls below.
MEM_SAMPLER_PAT='/tmp/macro_mem_[s]ampler.sh'

# start_mem_monitor <tool>: push the sampler to the VM and launch it in the
# background so it records the tool's memory footprint (bytes, once per
# $MEM_INTERVAL s) for the duration of the capture phase. setsid (as the sole
# statement in its ssh call, mirroring start_capture's ecapd launch) so it
# survives this SSH session ending — the perf measurement runs in a separate one.
start_mem_monitor() {
	local vm="$1"
	scp -q "$MACRO_DIR/workloads/mem_sampler.sh" "$vm":/tmp/macro_mem_sampler.sh
	# Clear any stale sampler + log in a SEPARATE ssh (see MEM_SAMPLER_PAT note).
	ssh "$vm" "pkill -f '$MEM_SAMPLER_PAT' 2>/dev/null || true; rm -f $MEM_SAMPLES_LOG"
	# Launch (this shell carries the un-bracketed path but no pkill, so it is safe).
	ssh "$vm" "OUT=$MEM_SAMPLES_LOG INTERVAL=$MEM_INTERVAL setsid bash /tmp/macro_mem_sampler.sh $vm </dev/null >/tmp/macro_mem_sampler.out 2>&1 &"
	echo "    memory monitor started on $vm (every ${MEM_INTERVAL}s)"
}

# stop_mem_monitor <tool>: stop the sampler and collect its samples. Sets
# MEM_SAMPLES_BYTES to a newline-separated list of byte values (empty if none).
stop_mem_monitor() {
	local vm="$1"
	ssh "$vm" "pkill -f '$MEM_SAMPLER_PAT' 2>/dev/null || true"
	MEM_SAMPLES_BYTES=$(ssh "$vm" "cat $MEM_SAMPLES_LOG 2>/dev/null" || true)
	local n
	n=$(printf '%s\n' "$MEM_SAMPLES_BYTES" | grep -c '[0-9]')
	echo "    memory monitor stopped on $vm ($n samples)"
}

# ----------------------------------------------------------------------------
# Capture lifecycle (per tool)
# ----------------------------------------------------------------------------

# start_capture <tool>: clear stale logs and start the tool's capture daemon.
start_capture() {
	local vm="$1"
	case "$vm" in
	provbpf)
		ssh "$vm" 'cd provbpf && make stop' >/dev/null 2>&1 || true
		ssh "$vm" 'rm -f /tmp/provbpf-*.log'
		ssh "$vm" 'cd provbpf && make start'
		;;
	conprov)
		ssh "$vm" 'systemctl stop conprovd.service' >/dev/null 2>&1 || true
		ssh "$vm" 'rm -f /root/conprov/*.log'
		ssh "$vm" 'systemctl start conprovd.service'
		;;
	camflow)
		# camflowd runs persistently and holds $CAMFLOW_LOG open, draining
		# relayfs into it. We toggle BOTH switches: `-e` (the capture subsystem)
		# and `-a` (whole-system capture).
		#
		# Crucially, the "off" state disables `-e`, not just `-a` (see
		# stop_capture). Reason: while the subsystem is merely *enabled* — even
		# with `-a false` — CamFlow's socket LSM hook drops the FIRST inbound
		# data packet of every new TCP connection, so each connection eats a
		# ~200ms TCP loss-probe retransmit before the server ever sees the
		# request. That turns the network context (50000 short-lived conns) into
		# a multi-hour-per-round crawl and, since `-a false` does NOT avoid it,
		# would equally taint the baseline. With `-e false` a localhost request
		# is ~0.5ms instead of ~205ms. So capture-OFF = `-e false`, and
		# capture-ON re-enables `-e` and then `-a`.
		#
		# The drop is UNAVOIDABLE while capturing (`-e true`): the recovery is a
		# client RTO retransmit, so the network setup lowers the loopback rto_min
		# (NET_RTO_MIN, default 1ms) to cut per-conn recovery from ~200ms toward the
		# rto_min floor and keep the 50000-conn run from taking ~1.7h. See
		# NET_RTO_MIN in benchmark.sh; the measured network overhead is therefore a
		# lower bound on the real-world (200ms-RTO) cost of the drop.
		#
		# DELETE the stale log before capture, don't truncate it in place.
		# camflowd holds $CAMFLOW_LOG open and writes sequentially (not O_APPEND),
		# so a `: > log` truncate resets the size to 0 but leaves the daemon's
		# file offset at the old end-of-file. Its next write then lands at that
		# offset, leaving a multi-GB sparse hole of NUL bytes BEFORE the JSON —
		# which is the "binary bytes before the JSONL" corruption we saw, not the
		# plain JSONL camflowd is supposed to emit. The fix is to stop the daemon,
		# rm the log, and restart so it reopens a fresh file at offset 0 (a bare
		# `rm` without the restart would orphan the open fd onto a deleted inode).
		ssh "$vm" "systemctl stop camflowd.service; rm -f $CAMFLOW_LOG; systemctl start camflowd.service"
		ssh "$vm" "camflow -e true; camflow -a true"
		;;
	eaudit)
		# Launch ecapd in the background, capturing into $EAUDIT_CAP. Kill any
		# stale instance first so a prior aborted run doesn't double-capture.
		# setsid (not nohup+disown) so ecapd survives this SSH session ending —
		# the perf measurement runs in a later, separate SSH session.
		# The '[e]auditd.py' pattern matches the running python process but NOT
		# this shell's own argv (which contains the literal '[e]auditd.py'), so
		# the kill doesn't terminate the script that issues it. Truncate the
		# readiness log ($EAUDIT_AG_LOG) on launch so the wait below only matches
		# THIS run's marker, not a stale one.
		ssh "$vm" "
			cd $EAUDIT_DIR
			pkill -INT -f '[e]auditd.py' 2>/dev/null || true
			sleep 1
			rm -f $EAUDIT_CAP $EAUDIT_PRINT
			setsid ./ecapd $EAUDIT_PY_OPTS -- -C $EAUDIT_CAP -f $EAUDIT_FLUSH </dev/null >$EAUDIT_AG_LOG 2>&1 &
		"
		# BLOCK until ecapd is actually logging. ecapd needs ~20-25s to JIT-
		# compile and attach its BPF programs and only then flips the kernel log
		# level to "log everything"; syscalls before that are NOT captured. The
		# short (~1.6s) file/process workloads finish well inside that window, so
		# a fixed post-start settle is not enough — without this wait the timed
		# workload runs before capture is live and the graph holds only a few
		# hundred background syscalls (a 99.9% "loss" that is really a missed
		# start). The C consumer prints $EAUDIT_READY_MARK just before logging is
		# enabled, so we poll for it. If it never appears (capture failed to come
		# up) we warn and continue so the sweep doesn't wedge — transfer_graph
		# then reports the empty/near-empty capture.
		ssh "$vm" '
			for _ in $(seq 1 '"$EAUDIT_READY_POLLS"'); do
				grep -q "'"$EAUDIT_READY_MARK"'" "'"$EAUDIT_AG_LOG"'" 2>/dev/null && exit 0
				sleep 1
			done
			echo "    WARNING: eaudit capture not ready after '"$EAUDIT_READY_POLLS"'s (no \"'"$EAUDIT_READY_MARK"'\" in '"$EAUDIT_AG_LOG"') — capture may be empty" >&2
		'
		;;
	spade)
		# start_capture spade runs a long sequence of separate SSH round-trips
		# (daemon check -> controller add storage/reporter -> rule-wait/strip) and
		# is otherwise silent, so a working-but-slow start can look hung. Echo each
		# step's progress so the quiet stretch is legible.
		#
		# Make sure the daemon is up (leave it running across contexts — its JVM
		# is slow to start). Probe the control interface, NOT `spade status`: the
		# status check is unreliable (see spade_control_alive) and will happily
		# report a dead JVM as "Running", after which every `add storage`/`add
		# reporter` below silently hits a refused control socket — no reporter, no
		# audit rules, an empty graph. If the control socket isn't answering, the
		# daemon is dead or a zombie; kill any stale process + pid file and start
		# a fresh JVM.
		echo "    [spade] checking daemon (control probe)..."
		if ! spade_control_alive "$vm"; then
			echo "    [spade] control unresponsive — restarting daemon (JVM is slow, up to 60s)..."
			ssh "$vm" "cd $SPADE_DIR && ./bin/spade kill >/dev/null 2>&1; pkill -f '[s]pade.core.Kernel' 2>/dev/null; rm -f spade.pid" || true
			# Redirect on the REMOTE side (</dev/null >/dev/null 2>&1): SPADE's
			# launcher backgrounds the JVM with `nohup java 2>&1 > /dev/null &`,
			# whose redirections are in the wrong order — stderr binds to the
			# current stdout (the SSH channel) BEFORE stdout goes to /dev/null, so
			# the JVM keeps the SSH channel's stderr fd open and this ssh call
			# never returns. The local `>/dev/null 2>&1` only muted the ssh client.
			ssh "$vm" "cd $SPADE_DIR && ./bin/spade start </dev/null >/dev/null 2>&1" || true
			for _ in $(seq 1 30); do
				spade_control_alive "$vm" && break
				sleep 2
			done
			spade_control_alive "$vm" || { echo "    WARNING: SPADE daemon failed to come up — capture will be empty" >&2; exit 0; }
		fi
		# Clear any reporter/storage left over from an aborted run, truncate the
		# output, then add the JSON storage and the Audit reporter. Storage first
		# so a sink exists before the reporter starts emitting.
		echo "    [spade] loading JSON storage + Audit reporter..."
		ssh "$vm" "cd $SPADE_DIR && printf 'remove reporter Audit\nremove storage JSON\nexit\n' | ./bin/spade control" >/dev/null 2>&1 || true
		ssh "$vm" ": > $SPADE_JSON"
		ssh "$vm" "cd $SPADE_DIR && printf 'add storage JSON output=$SPADE_JSON\nadd reporter Audit\nexit\n' | ./bin/spade control" >/dev/null 2>&1
		# Wait for the reporter to install its uid-filtered audit rules, then strip
		# the '-F uid' field for whole-system (every-user) capture, re-adding the
		# rules with their '-F pid!=' self-exclusions intact (loop prevention). The
		# pid exclusions are read back from the live rules, so SPADE's own current
		# pids stay excluded.
		#
		# Then size the kernel audit queue so the workload is never throttled by
		# capture backpressure: a big backlog and, critically, --backlog_wait_time 0.
		# The default (failure=1, backlog_wait_time>0, backlog_limit 64) makes the
		# kernel SLEEP any syscall-generating process when the queue is full — under
		# postmark's syscall rate SPADE can't drain fast enough, so the workload (and
		# even auditctl/the SPADE controller) stall, looking like a hang and tainting
		# the overhead with audit wait. With --backlog_wait_time 0 the kernel drops
		# events instead of blocking; those drops are exactly the log loss the
		# witness already measures, so overhead reflects SPADE's cost, not backpressure.
		echo "    [spade] stripping -F uid for whole-system capture + sizing audit queue..."
		ssh "$vm" '
			found=0
			for _ in $(seq 1 20); do
				if auditctl -l 2>/dev/null | grep -q -- "-F uid"; then found=1; break; fi
				sleep 1
			done
			[ "$found" = 1 ] || { echo "    WARNING: SPADE audit rules never appeared — capture may be empty" >&2; exit 0; }
			mapfile -t RULES < <(auditctl -l | sed -E "s/ -F uid[^ ]*//g")
			auditctl -D >/dev/null 2>&1
			for r in "${RULES[@]}"; do auditctl $r >/dev/null 2>&1; done
			auditctl -b 65536 --backlog_wait_time 0 >/dev/null 2>&1
		'
		;;
	auditd)
		# Capture ON: (re)start auditd over a fresh log and load whole-system
		# syscall rules. Each step below mirrors a tool-specific gotcha, so the
		# order matters.
		ssh "$vm" "
			# 1) Don't rotate mid-window. A heavy syscall workload blows past the
			#    stock max_log_file=8 MB, and the default ROTATE action would DISCARD
			#    the earlier records — so the witness/edge counts would reflect only
			#    the last few MB. IGNORE keeps a single growing file we read in full.
			#    Idempotent; the original conf is preserved in ${AUDITD_CONF}.macro.bak.
			#    auditd re-reads the conf on the (re)start below.
			if ! grep -qiE '^[[:space:]]*max_log_file_action[[:space:]]*=[[:space:]]*IGNORE' $AUDITD_CONF; then
				cp -n $AUDITD_CONF ${AUDITD_CONF}.macro.bak 2>/dev/null || true
				if grep -qiE '^[[:space:]]*max_log_file_action' $AUDITD_CONF; then
					sed -i -E 's/^[[:space:]]*max_log_file_action[[:space:]]*=.*/max_log_file_action = IGNORE/I' $AUDITD_CONF
				else
					echo 'max_log_file_action = IGNORE' >> $AUDITD_CONF
				fi
			fi
			# 2) Fresh log: stop the daemon, TRUNCATE in place (keeps the SELinux
			#    label auditd requires — a fresh rm would lose it), then start so the
			#    daemon reopens at offset 0 and re-reads the conf.
			service auditd stop >/dev/null 2>&1 || true
			: > $AUDITD_LOG 2>/dev/null || true
			service auditd start
			# 3) Whole-system syscall capture (b64 + b32). EXCLUDE the audit daemon's
			#    own activity first: under '-S all' auditd's log writes / netlink
			#    syscalls are themselves audited and feed back, inflating the graph
			#    and amplifying load. 'never' rules must precede the catch-all — the
			#    kernel exit filter takes the first matching rule. A rule with no -S
			#    matches all syscalls (auditctl lists it back as '-S all').
			auditctl -D >/dev/null 2>&1
			auditctl -a never,exit  -F arch=b64 -F exe=/usr/sbin/auditd     >/dev/null 2>&1
			auditctl -a never,exit  -F arch=b32 -F exe=/usr/sbin/auditd     >/dev/null 2>&1
			auditctl -a never,exit  -F arch=b64 -F exe=/usr/sbin/sedispatch >/dev/null 2>&1
			auditctl -a always,exit -F arch=b64 -S all                     >/dev/null 2>&1
			auditctl -a always,exit -F arch=b32 -S all                     >/dev/null 2>&1
			# 4) Drop, don't block, when the kernel audit queue fills — same policy as
			#    SPADE. The default (failure=1, backlog_wait_time>0) makes the kernel
			#    SLEEP every syscall-generating process under load, tainting overhead
			#    with audit backpressure; --backlog_wait_time 0 drops instead, and
			#    those drops are exactly the log loss the witness already measures.
			auditctl -b 65536 --backlog_wait_time 0 >/dev/null 2>&1
		"
		;;
	lttng)
		# Capture ON: (re)create a kernel recording session over a fresh trace dir,
		# enable all syscalls + a pid context, and start it.
		ssh "$vm" "
			# Ensure the session daemon is up (needed for every lttng command; not a
			# systemd service here — started on demand).
			pgrep -x lttng-sessiond >/dev/null 2>&1 || { lttng-sessiond --daemonize; sleep 1; }
			# Drop any prior session and its trace, then create a fresh one. CTF 1.8
			# (not LTTng 2.15's default CTF 2) so the VM's babeltrace2 2.0.x can read it.
			lttng destroy $LTTNG_SESSION >/dev/null 2>&1 || true
			rm -rf $LTTNG_TRACE_DIR
			lttng create $LTTNG_SESSION --trace-format=ctf-1.8 --output=$LTTNG_TRACE_DIR >/dev/null
			# Record every kernel system call, and attach a pid context so each event
			# carries the process id (count_graph.py maps distinct pids to nodes).
			lttng enable-event --kernel --syscall --all -s $LTTNG_SESSION >/dev/null
			lttng add-context --kernel -t pid -s $LTTNG_SESSION >/dev/null 2>&1 || true
			lttng start $LTTNG_SESSION >/dev/null
		"
		;;
	*)
		echo "ERROR: unknown tool '$vm'" >&2
		return 1
		;;
	esac
	echo "    capture started on $vm"
}

# stop_capture <tool>: stop the daemon and wait for buffered records to flush.
stop_capture() {
	local vm="$1"
	case "$vm" in
	provbpf)
		ssh "$vm" 'cd provbpf && make stop'
		;;
	conprov)
		ssh "$vm" 'systemctl stop conprovd.service'
		_wait_conprov_quiesce "$vm"
		;;
	camflow)
		# Turn capture fully off: deactivate whole-system (`-a false`) AND
		# disable the capture subsystem (`-e false`). Disabling `-e` is what
		# makes the next warmup/baseline phase fast — leaving `-e true` cripples
		# the network context with a ~200ms-per-connection packet drop (see
		# start_capture). Then wait for $CAMFLOW_LOG to stop growing (the relay
		# can still be draining) so the transferred graph is complete and the VM
		# is quiet for the next context. Leave the daemon running.
		ssh "$vm" "camflow -a false; camflow -e false"
		_wait_file_quiesce "$vm" "$CAMFLOW_LOG"
		;;
	eaudit)
		# SIGINT is ecapd's clean-shutdown signal (the same as Ctrl-C): it
		# flushes its caches and finalizes the capture file. The file is written
		# during this shutdown, so wait for it to settle before transferring.
		# '[e]auditd.py' matches the daemon but not this shell's own argv.
		ssh "$vm" "pkill -INT -f '[e]auditd.py' 2>/dev/null || true; sleep 15"
		;;
	spade)
		# Stop capture without killing the daemon. Remove the reporter first so it
		# drains its buffer into the storage. Wait for the JSON file to stop
		# growing, then remove the storage, which writes the closing "]", flushes
		# and closes the file so the transferred graph is complete.
		ssh "$vm" "cd $SPADE_DIR && printf 'remove reporter Audit\nexit\n' | ./bin/spade control" >/dev/null 2>&1 || true
		_wait_file_quiesce "$vm" "$SPADE_JSON"
		ssh "$vm" "cd $SPADE_DIR && printf 'remove storage JSON\nexit\n' | ./bin/spade control" >/dev/null 2>&1 || true
		# Tear down the audit rules ourselves. `remove reporter Audit` only deletes
		# the rules SPADE itself installed — but start_capture replaced those with
		# its OWN auditctl-added, uid-stripped copies, which the reporter knows
		# nothing about, so they survive and keep capturing every syscall
		# system-wide with no consumer draining them. Left behind they taint the
		# next baseline with capture overhead and saturate the kernel audit backlog
		# (manifesting as huge `lost` counts). Flush them and restore audit's
		# defaults so the next phase starts clean.
		ssh "$vm" "auditctl -D >/dev/null 2>&1; auditctl -b 8192 --backlog_wait_time 60000 >/dev/null 2>&1" || true
		sleep 3
		;;
	auditd)
		# Capture OFF. Remove the syscall rules FIRST so the kernel stops auditing
		# (a clean off-state for the next baseline) — then let the daemon drain any
		# remaining backlog to disk before stopping it, so the transferred log is
		# complete. Restore the default backlog. The conf's IGNORE is left in place
		# (harmless: the log is truncated at the next start_capture, and the original
		# is preserved in ${AUDITD_CONF}.macro.bak).
		ssh "$vm" "auditctl -D >/dev/null 2>&1; auditctl -b 64 --backlog_wait_time 60000 >/dev/null 2>&1" || true
		# Only drain + stop if the daemon is actually running. A tool-start cleanup
		# call can find auditd already stopped with an empty log, where
		# _wait_file_quiesce (which never breaks on a zero-size file) would otherwise
		# spin to its 90s deadline.
		if ssh "$vm" "systemctl is-active --quiet auditd"; then
			_wait_file_quiesce "$vm" "$AUDITD_LOG"
			ssh "$vm" "service auditd stop >/dev/null 2>&1 || true"
		fi
		;;
	lttng)
		# `lttng stop` blocks until the ring buffers are flushed to the on-disk CTF
		# trace ("Waiting for data availability"), so the trace is complete when it
		# returns. Leave the (stopped) session in place — transfer_graph decodes its
		# trace and then destroys it. The next start_capture also destroys first.
		ssh "$vm" "lttng stop $LTTNG_SESSION >/dev/null 2>&1" || true
		sleep 3
		;;
	esac
	echo "    capture stopped on $vm"
}

# conprovd flushes lazily; block until its log size stops growing (cap 60s).
_wait_conprov_quiesce() {
	local vm="$1" prev=-1 cur deadline
	deadline=$(( $(date +%s) + 60 ))
	while :; do
		cur=$(ssh "$vm" 'cat /root/conprov/*.log 2>/dev/null | wc -c' 2>/dev/null || echo 0)
		if [ "$cur" -gt 0 ] && [ "$cur" = "$prev" ]; then break; fi
		[ "$(date +%s)" -ge "$deadline" ] && break
		prev=$cur
		sleep 2
	done
}

# Block until a remote file stops growing (two equal non-zero size samples).
# Used after camflow capture stops: the kernel relay can still be draining into
# the log, so we wait for it to settle before transferring (else the graph is
# truncated) — and so the VM is quiet before the next context. Cap ~90s.
_wait_file_quiesce() {
	local vm="$1" f="$2" prev=-1 cur deadline
	deadline=$(( $(date +%s) + 90 ))
	while :; do
		cur=$(ssh "$vm" "stat -c %s '$f' 2>/dev/null || echo 0" 2>/dev/null || echo 0)
		if [ "$cur" -gt 0 ] && [ "$cur" = "$prev" ]; then break; fi
		[ "$(date +%s)" -ge "$deadline" ] && break
		prev=$cur
		sleep 2
	done
}

# transfer_graph <tool> <dest.jsonl>: copy the captured provenance graph back.
# Always leaves a (possibly empty) file at <dest>; warns loudly when the tool
# produced nothing so a misconfigured capture doesn't abort the whole sweep.
transfer_graph() {
	local vm="$1" dest="$2" remote
	# Delete any stale local graph before pulling a fresh one, so a failed/empty
	# capture can never leave a previous run's bytes behind under this name.
	rm -f "$dest"; : >"$dest"
	case "$vm" in
	provbpf)
		remote=$(ssh "$vm" 'ls -t /tmp/provbpf-*.log 2>/dev/null | head -1')
		if [ -n "$remote" ]; then
			scp "$vm":"$remote" "$dest"
			# /tmp is tmpfs (RAM) on these VMs; reclaim it now that it's copied.
			ssh "$vm" 'rm -f /tmp/provbpf-*.log' 2>/dev/null || true
		else
			echo "    WARNING: no /tmp/provbpf-*.log on $vm — capture produced no graph" >&2
		fi
		;;
	conprov)
		# conprovd writes several dated *.log files per session; concatenate
		# them in chronological order (same-day glob sorts that way).
		ssh "$vm" 'cat /root/conprov/*.log 2>/dev/null' >"$dest"
		[ -s "$dest" ] || echo "    WARNING: no /root/conprov/*.log on $vm — capture produced no graph" >&2
		ssh "$vm" 'rm -f /root/conprov/*.log' 2>/dev/null || true
		;;
	camflow)
		if ssh "$vm" "test -s $CAMFLOW_LOG"; then
			scp "$vm":"$CAMFLOW_LOG" "$dest"
			# $CAMFLOW_LOG lives in tmpfs (RAM) and grows to many GB under load;
			# truncate it in place now that it is copied, to free the VM's memory
			# before the next context. This in-place truncate would leave camflowd
			# writing past the old offset into a NUL-byte hole — but capture is OFF
			# (`-e false`) here so it writes ~nothing, and the next start_capture
			# fully deletes the log and restarts the daemon, which is what actually
			# guarantees the following run begins from a clean offset-0 file.
			ssh "$vm" ": > $CAMFLOW_LOG" 2>/dev/null || true
		else
			echo "    WARNING: $vm:$CAMFLOW_LOG missing/empty — is camflowd running and its 'output' set to $CAMFLOW_LOG? (override with CAMFLOW_LOG=...)" >&2
		fi
		;;
	eaudit)
		# Offline-parse the binary capture ($EAUDIT_CAP) into a readable syscall
		# log via the eaudit parser, then fetch that log (count_graph.py reads it
		# with --format eaudit). The parser prints its summary to stdout, which
		# we discard; the per-record lines go to the -P print file.
		ssh "$vm" "cd $EAUDIT_DIR && ./eaudit -I $EAUDIT_CAP -P $EAUDIT_PRINT >/tmp/macro_eaudit.parse 2>&1" || true
		if ssh "$vm" "test -s $EAUDIT_PRINT"; then
			scp "$vm":"$EAUDIT_PRINT" "$dest"
		else
			echo "    WARNING: $vm:$EAUDIT_PRINT empty — did ecapd capture anything? (see $vm:$EAUDIT_AG_LOG)" >&2
		fi
		# Reclaim tmpfs: both the binary capture and the readable log can be huge.
		ssh "$vm" "rm -f $EAUDIT_CAP $EAUDIT_PRINT" 2>/dev/null || true
		;;
	spade)
		# SPADE's JSON storage wrote $SPADE_JSON (a single JSON array). count_graph
		# .py reads it with --format json. /tmp is tmpfs (RAM) and the file grows
		# large under load, so truncate it after copying to free the VM's memory.
		if ssh "$vm" "test -s $SPADE_JSON"; then
			scp "$vm":"$SPADE_JSON" "$dest"
			ssh "$vm" ": > $SPADE_JSON" 2>/dev/null || true
		else
			echo "    WARNING: $vm:$SPADE_JSON missing/empty — did the Audit reporter capture? (its rules must have the '-F uid' field stripped; see start_capture)" >&2
		fi
		;;
	auditd)
		# auditd wrote the ENRICHED audit log to $AUDITD_LOG; count_graph.py reads it
		# with --format auditd. stop_capture has already stopped the daemon, so we can
		# truncate the log in place after copying (keeps the SELinux label for the
		# next start_capture's fresh-log truncate).
		if ssh "$vm" "test -s $AUDITD_LOG"; then
			scp "$vm":"$AUDITD_LOG" "$dest"
			ssh "$vm" ": > $AUDITD_LOG" 2>/dev/null || true
		else
			echo "    WARNING: $vm:$AUDITD_LOG missing/empty — did auditd start and load syscall rules? (see start_capture)" >&2
		fi
		;;
	lttng)
		# Decode the binary CTF trace to text with babeltrace2 ON THE VM and STREAM
		# its stdout back into $dest (count_graph.py reads it with --format lttng).
		# Streaming keeps the large decoded text off the RAM-tight VM's tmpfs — only
		# the compact CTF trace ever lives there. babeltrace2 warnings go to stderr
		# (discarded); a CTF-version mismatch would yield an empty $dest (see the
		# --trace-format=ctf-1.8 note in start_capture). Then destroy + reclaim.
		ssh "$vm" "babeltrace2 $LTTNG_TRACE_DIR 2>/dev/null" >"$dest" || true
		[ -s "$dest" ] || echo "    WARNING: babeltrace2 produced no events from $vm:$LTTNG_TRACE_DIR — did the session capture, and is the trace CTF 1.8? (see start_capture)" >&2
		ssh "$vm" "lttng destroy $LTTNG_SESSION >/dev/null 2>&1; rm -rf $LTTNG_TRACE_DIR" || true
		;;
	esac
	echo "    graph saved to $dest ($(wc -l <"$dest") lines)"
}

# ----------------------------------------------------------------------------
# Wall-clock measurement (eaudit/eval methodology)
# ----------------------------------------------------------------------------

# remote_time <tool> <bench-cmd> [work-reps]: run <bench-cmd> <work-reps> times
# back-to-back on the VM inside ONE `time` measurement, and set T_REAL/T_USER/
# T_SYS to the wall/user/sys seconds of the whole timed region. Mirrors eaudit/
# eval/bmrun's bmark(), which times the workload with the shell builtin `time`
# and records real/user/sys. TIMEFORMAT='%R %U %S' makes `time` emit three
# space-separated seconds values (trivial to parse, unlike the default 'Xm Y.Zs')
# on the timed group's stderr; the workload's own output is discarded and only
# that final time line is read back. Quoting mirrors warmup()'s proven
# `bash -c $(printf '%q' ...)` pattern.
#
# What %U/%S (the OS-reported CPU time, via getrusage) covers: every process the
# timed shell tree spawns AND reaps — including the run_* scripts' backgrounded
# parallel workers, whose rusage bash folds into RUSAGE_CHILDREN when `wait`
# collects them — so the workload's full process tree is accounted. NOT covered:
# independent daemons, i.e. the capture tools' userspace consumers (camflowd,
# ecapd, the SPADE JVM, conprovd) and nginx in the network context. Capture work
# executed in the workload's own kernel paths (LSM hooks, BPF programs, audit
# record generation in syscall context) IS charged to the workload's %S, so the
# CPU-time overhead isolates the inline capture cost; the asynchronous consumer
# cost shows up only in wall-clock (via CPU/IO contention) and in the memory
# sampling, and the capture-ON network CPU figure excludes nginx's server-side
# cost on both clocks' user/sys.
remote_time() {
	local vm="$1" cmd="$2" reps="${3:-1}" line
	line=$(ssh "$vm" "TIMEFORMAT='%R %U %S'; { time { for _ in \$(seq 1 $reps); do bash -c $(printf '%q' "$cmd") >/dev/null 2>&1; done; } ; } 2>&1 | tail -1")
	read -r T_REAL T_USER T_SYS <<<"$line"
	T_REAL=${T_REAL:-0}; T_USER=${T_USER:-0}; T_SYS=${T_SYS:-0}
}

# _median / _stddev: read numbers (one per line) from stdin, print the median /
# sample standard deviation. The median is robust to the occasional outlier rep;
# the stddev gives the spread we draw as the overhead error bar. Empty/one-value
# input yields 0 (no spread to report).
_median() {
	sort -n | awk '
		{ a[NR] = $1 }
		END {
			if (NR == 0) { print 0; exit }
			m = int((NR + 1) / 2)
			if (NR % 2) printf "%.4f", a[m]
			else        printf "%.4f", (a[m] + a[m + 1]) / 2
		}'
}
_stddev() {
	awk '
		{ x[NR] = $1; s += $1 }
		END {
			if (NR < 2) { print 0; exit }
			mean = s / NR
			for (i = 1; i <= NR; i++) { d = x[i] - mean; ss += d * d }
			printf "%.4f", sqrt(ss / (NR - 1))
		}'
}

# warmup <tool> <bench-cmd> [count]: untimed run(s) to prime caches. Defaults to
# one run; cache-sensitive workloads (postmark) pass a higher count so the page
# cache reaches a stable warm plateau before the measured rounds.
warmup() {
	local count="${3:-1}" i
	for ((i = 0; i < count; i++)); do
		ssh "$1" "bash -c $(printf '%q' "$2")" >/dev/null 2>&1 || true
	done
}

# append_csv <file> <header> <fields...>: write header once, then a row. If the
# file already exists with a DIFFERENT header (a schema change between runs), it
# is rotated aside first — appending rows under a mismatched header would
# silently shift columns for every downstream reader.
append_csv() {
	local file="$1" header="$2"
	shift 2
	if [ -f "$file" ] && [ "$(head -1 "$file")" != "$header" ]; then
		local old="${file%.csv}.old.$(date +%Y%m%d%H%M%S).csv"
		echo "    NOTE: $file header differs from the current schema — rotating it to $old" >&2
		mv "$file" "$old"
	fi
	[ -f "$file" ] || echo "$header" >"$file"
	(IFS=,; echo "$*") >>"$file"
}

# overhead_pct <baseline_s> <capture_s>: echo the duration overhead percentage,
# or NA when the baseline is zero. The values are passed as awk VARIABLES, not
# interpolated into the program text: gawk constant-folds literal arithmetic at
# parse time, so an interpolated `... / 0` aborts the whole program (emitting
# nothing at all) even though the else branch would never run.
overhead_pct() {
	awk -v b="$1" -v c="$2" 'BEGIN { if (b == 0) print "NA"; else printf "%.2f", ((c - b) / b) * 100 }'
}

# network_groundtruth <vm>: the network witness ground truth measured directly
# from httperf rather than assumed. Sums the "connections N" field over every
# "Total:" summary run_httperf logged to $HTTPERF_OUT during the capture window
# (8 parallel clients x GRAPH_ROUNDS rounds). Each TCP connection is one server-
# side accept(), so this sum IS the true accept ground truth. This replaces the
# old threads*iter (one-accept-per-session) assumption, which over-counted badly:
# httperf reuses a single keepalive connection across a session's 157 requests, so
# the real connection count is a fraction of the session count and every tool
# looked lossy against it. Prints the integer sum (0 if the log is missing/empty).
network_groundtruth() {
	local vm="$1"
	ssh "$vm" "cat $HTTPERF_OUT 2>/dev/null" 2>/dev/null \
		| awk '{ for (i = 1; i <= NF; i++) if ($i == "connections") s += $(i + 1) } END { print s + 0 }'
}
