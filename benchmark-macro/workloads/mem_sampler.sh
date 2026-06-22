#!/bin/bash
# ============================================================================
# Capture-tool memory sampler (runs ON the VM during the macro-benchmark)
# ============================================================================
# Records the *capture tool's* current memory footprint, in BYTES, once every
# $INTERVAL seconds, to $OUT. One value per line; non-numeric reads (an unset or
# "infinity" cgroup limit, a momentarily-absent process) are skipped so the log
# holds only real samples.
#
# Argument: <tool>  (camflow|conprov|provbpf|eaudit|spade|auditd|lttng)
#
# How memory is read per tool:
#   * camflow / conprov / provbpf / auditd run under systemd, so we read their
#     service cgroup's MemoryCurrent (the whole cgroup: the daemon + anything it
#     spawns, as accounted by the kernel). provbpf falls back to process RSS if its
#     unit isn't present (it may be driven via `make start`).
#   * SPADE, eAudit and LTTng are NOT systemd services in this benchmark, so we sum
#     the resident set size (RSS) of their capture process tree instead — the java
#     `spade.core.Kernel` daemon plus the `spadeAuditBridge` helper for SPADE, the
#     `ecapd`/`eauditd.py` auditor for eAudit, and the `lttng-sessiond` +
#     `lttng-consumerd` daemons for LTTng.
# ============================================================================
tool="$1"
OUT="${OUT:-/tmp/macro_mem_samples.log}"
INTERVAL="${INTERVAL:-1}"

# MemoryCurrent (bytes) of a systemd service, or empty/non-numeric if unset.
cgroup_bytes() { systemctl show "$1" --property=MemoryCurrent --value 2>/dev/null; }

# Summed RSS (bytes) of every process whose command line matches the extended
# regex $1. ps reports RSS in KiB, so scale to bytes for parity with the cgroup
# reading. pgrep excludes itself, so the sampler never counts its own memory.
rss_bytes() {
	local pids
	pids=$(pgrep -f "$1" 2>/dev/null | tr '\n' ' ')
	[ -n "$pids" ] || return 0
	ps -o rss= -p $pids 2>/dev/null | awk '{s += $1} END { if (s > 0) print s * 1024 }'
}

sample() {
	case "$tool" in
	camflow) cgroup_bytes camflowd.service ;;
	conprov) cgroup_bytes conprovd.service ;;
	provbpf)
		local v
		v=$(cgroup_bytes provbpfd.service)
		case "$v" in '' | *[!0-9]*) v=$(rss_bytes 'provbpfd') ;; esac
		echo "$v"
		;;
	spade) rss_bytes 'spade\.core\.Kernel|spadeAuditBridge' ;;
	eaudit) rss_bytes 'eauditd\.py' ;;
	auditd) cgroup_bytes auditd.service ;;
	lttng) rss_bytes 'lttng-sessiond|lttng-consumerd' ;;
	esac
}

: >"$OUT"
while true; do
	v=$(sample)
	case "$v" in
	'' | *[!0-9]*) ;; # skip empty / "[not set]" / "infinity" / no process
	*) echo "$v" >>"$OUT" ;;
	esac
	sleep "$INTERVAL"
done
