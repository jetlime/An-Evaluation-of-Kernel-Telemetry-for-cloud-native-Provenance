#!/usr/bin/env python3
"""Count nodes, edges and witness relations in a captured provenance graph

The macro-benchmark captures one provenance/audit log per evaluated tool and
reports, for that file:

    nodes,edges,witness_observed,<';'-joined witness relation names>

where ``witness_observed`` is the number of records matching the canary
relations/syscalls for the given ``--context`` (see ``CONTEXT_WITNESS`` and
``estimate log loss.md``). This script is the single source of truth for *which*
relations are the witness; the driver only supplies the context (``--witness``
overrides it for ad-hoc analysis). The driver compares ``witness_observed``
against the ground-truth count the workload is known to produce to estimate each
tool's log loss.

Two input formats are supported via ``--format``:

  * ``json`` (default) — line-delimited JSON, as emitted by CamFlow, ConProv and
    ProvBPF. Each record is either a *relation* (edge), identified by a
    ``relation_type``/``relation`` field with two endpoints referencing the
    nodes it connects, or a *node* declaration carrying its own id. SPADE's JSON
    storage is also read here: it emits a single JSON *array* (a ``[`` header, a
    ``]`` footer, and each record on its own line prefixed with ``,``), which we
    normalise per line (strip the leading separator, skip the brackets) so the
    same record logic applies; SPADE names the specific relation under
    ``annotations.operation`` (e.g. "open", "accept", "fork").

  * ``eaudit`` — the readable syscall log produced by ``eaudit -I <cap> -P``.
    eAudit is a syscall auditor rather than a graph builder, so we map each
    syscall record to an *edge* (one event) and each distinct ``pid`` to a
    *node*; ``witness_observed`` counts records of the witness syscall(s).

  * ``auditd`` — the Linux Audit daemon's ENRICHED ``audit.log``. Like eAudit it
    is a syscall auditor, so each ``type=SYSCALL`` record is one *edge* and each
    distinct ``pid`` a *node*. The ENRICHED format carries the resolved syscall
    name in a trailing ``SYSCALL=<name>`` field, which we read directly (falling
    back to the x86_64 syscall-number table for the witness syscalls if a log is
    not enriched). Syscall-name variants are normalised to the witness vocabulary
    the other tools use (e.g. glibc's ``openat`` -> "open", nginx's ``accept4`` ->
    "accept") so ``witness_observed`` is comparable across tools.

  * ``lttng`` — an LTTng kernel trace, decoded to text by ``babeltrace2``. LTTng is
    a kernel tracer (recording all syscalls here), so as for eAudit/auditd each
    trace event is one *edge* and each distinct ``pid`` (captured via an LTTng pid
    context) a *node*. ``witness_observed`` counts the ``syscall_entry_<name>``
    events of the witness syscalls (entry only, with the same name normalisation).
"""

import argparse
import json
import re
import sys

# Candidate keys under which a relation record stores the identifier of its
# source / destination node. Different tools (and schema versions) name these
# differently, so we probe all of them and keep whatever matches.
FROM_KEYS = ("from_id", "from", "sender", "cf:sender", "tail", "source")
TO_KEYS = ("to_id", "to", "receiver", "cf:receiver", "head", "target")
# Candidate keys under which a stand-alone node record stores its identifier.
NODE_ID_KEYS = ("id", "cf:id", "Identifier", "identifier", "node_id")
# CamFlow's top-level W3C-PROV relation types (the line is an edge; its specific
# relation name — open/free/clone_mem/... — lives in annotations.relation_type).
PROV_EDGE_TYPES = {
    "used", "wasgeneratedby", "wasderivedfrom", "wasinformedby",
    "wasassociatedwith", "wasstartedby", "wasendedby", "wasattributedto",
}

# Witness relations/syscalls per activity context: the canary events whose
# ground-truth count the workload fixes, used to estimate each tool's log loss
# (see `estimate log loss.md`). These names cover all evaluated tools:
#   * file -> file "open".
#   * network -> server-side "accept" (CamFlow also emits "accept_socket" for the
#       same event, so we count only "accept" to avoid double-counting; eAudit's
#       accept syscall is likewise "accept"; SPADE maps accept/accept4 to
#       "accept").
#   * process -> "clone" (ProvBPF/ConProv/eAudit), "clone_mem" (CamFlow) or
#       "fork" (SPADE classifies a process-creating clone() as fork; the shbm
#       workload's /bin/echo forks land under "fork", with a handful of "clone").
# This is the single source of truth for what the witness is; the driver only
# supplies the context. Override with --witness for ad-hoc analysis.
CONTEXT_WITNESS = {
    "file": ("open",),
    "network": ("accept",),
    "process": ("clone", "clone_mem", "fork"),
}


def _relation_name(obj):
    """Return the relation name of an edge record, or None for a node record.

    The name returned is the *specific* relation (e.g. "open", "clone_mem"), so
    that it can be matched against the witness set. Three schemas are handled:
      * ProvBPF / ConProv — flat: top-level "relation_type"/"relation".
      * CamFlow — W3C-PROV: top-level "type" is a relation type (Used, Was*),
        endpoints are top-level "from"/"to", and the specific relation name is
        nested under "annotations": {"relation_type": ...}.
    """
    # Flat schema: top-level relation field.
    for key in ("relation_type", "relation"):
        val = obj.get(key)
        if val is not None:
            return str(val)
    # CamFlow: nested relation name under annotations, on a PROV edge line.
    ann = obj.get("annotations")
    is_prov_edge = str(obj.get("type", "")).lower() in PROV_EDGE_TYPES or _has_endpoints(obj)
    if is_prov_edge and isinstance(ann, dict):
        # CamFlow nests the name under relation_type/relation; SPADE under
        # "operation" (e.g. "open", "fork", "accept", "mmap (write)").
        nested = ann.get("relation_type") or ann.get("relation") or ann.get("operation")
        if nested is not None:
            return str(nested)
    # PROV edge with endpoints but no nested name: fall back to the PROV type.
    if str(obj.get("type", "")).lower() in PROV_EDGE_TYPES and _has_endpoints(obj):
        return str(obj["type"])
    return None


def _has_endpoints(obj):
    return any(k in obj for k in FROM_KEYS) and any(k in obj for k in TO_KEYS)


def _extract_id(value):
    """Coerce an endpoint value (scalar or nested object) into a node id."""
    if isinstance(value, dict):
        for key in NODE_ID_KEYS:
            if key in value:
                return str(value[key])
        # Fall back to a stable serialization so distinct objects stay distinct.
        return json.dumps(value, sort_keys=True)
    return str(value)


def _first(obj, keys):
    for key in keys:
        if key in obj:
            return obj[key]
    return None


def count(path, witness_relations):
    nodes = set()
    edges = 0
    witness = 0
    with open(path, "r", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            # SPADE's JSON storage wraps the records in a single JSON array: a
            # "[" header line, a "]" footer line, and each record on its own line
            # prefixed with "," as the element separator. Drop the brackets and a
            # leading separator so the record parses; both are absent in the true
            # JSONL emitted by CamFlow/ConProv/ProvBPF, so this is a no-op there.
            if line in ("[", "]"):
                continue
            if line.startswith(","):
                line = line[1:]
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            relation = _relation_name(obj)
            if relation is not None:
                edges += 1
                if relation in witness_relations:
                    witness += 1
                src = _first(obj, FROM_KEYS)
                dst = _first(obj, TO_KEYS)
                if src is not None:
                    nodes.add(_extract_id(src))
                if dst is not None:
                    nodes.add(_extract_id(dst))
            else:
                node_id = _first(obj, NODE_ID_KEYS)
                if node_id is not None:
                    nodes.add(_extract_id(node_id))
    return len(nodes), edges, witness


# Match one eAudit readable record and capture its pid and syscall name. The
# syscall is followed either by "(args)" or, for some calls (clone, execve), by
# a bare " ret=..." with no parentheses — so we capture the first identifier
# token after the pid/tid prefix regardless of what follows it. Examples:
#   1780651975.123:00000:    pid=1873: close(fd=40)
#   1780651975.206:00005:     pid=907: tid=911: close(fd=7)
#   1780651978.380:00563:    pid=1873: clone ret=1919 parent_tid=1872 ...
_EAUDIT_RE = re.compile(
    r"^\d+\.\d+:\d+:\s+pid=(\d+):(?:\s+tid=\d+:)?\s+([A-Za-z_][A-Za-z0-9_]*)"
)


def count_eaudit(path, witness_syscalls):
    pids = set()
    edges = 0
    witness = 0
    with open(path, "r", errors="replace") as fh:
        for line in fh:
            m = _EAUDIT_RE.match(line)
            if not m:
                continue
            edges += 1  # one syscall record == one event/edge
            pids.add(m.group(1))
            if m.group(2) in witness_syscalls:
                witness += 1
    return len(pids), edges, witness


# auditd ENRICHED records: each "type=SYSCALL" line carries the syscall name in a
# trailing "SYSCALL=<name>" field (after a 0x1d group separator) and the actor's
# pid in "pid=<n>" (the "\bpid=" boundary skips "ppid="). The raw "syscall=<num>"
# field is the un-enriched fallback. Examples (truncated):
#   type=SYSCALL msg=audit(...): arch=c000003e syscall=257 ... ppid=8 pid=9 ... SYSCALL=openat ...
_AUDITD_NAME_RE = re.compile(r"SYSCALL=([A-Za-z0-9_]+)")
_AUDITD_NUM_RE = re.compile(r"\bsyscall=(\d+)")
_AUDITD_PID_RE = re.compile(r"\bpid=(\d+)")
# Normalise syscall-name variants to the witness vocabulary CONTEXT_WITNESS uses
# (and that the other tools emit), so the witness count is comparable: glibc opens
# files with openat, nginx accepts with accept4, bash forks with clone/vfork. Shared
# by the auditd and LTTng syscall parsers below.
_SYSCALL_WITNESS_ALIASES = {
    "openat": "open", "openat2": "open",
    "accept4": "accept",
    "clone3": "clone", "vfork": "fork",
}
# Fallback x86_64 (arch=c000003e) syscall numbers for the witness syscalls, used
# only when a log is not ENRICHED (no "SYSCALL=<name>" field). Names are already
# normalised to the witness vocabulary above.
_AUDITD_NUM_TO_NAME = {
    "2": "open", "257": "open", "437": "open",   # open, openat, openat2
    "43": "accept", "288": "accept",             # accept, accept4
    "56": "clone", "435": "clone",               # clone, clone3
    "57": "fork", "58": "fork",                  # fork, vfork
}


def count_auditd(path, witness_syscalls):
    pids = set()
    edges = 0
    witness = 0
    with open(path, "r", errors="replace") as fh:
        for line in fh:
            if "type=SYSCALL" not in line:
                continue
            edges += 1  # one SYSCALL record == one event/edge
            mp = _AUDITD_PID_RE.search(line)
            if mp:
                pids.add(mp.group(1))
            mn = _AUDITD_NAME_RE.search(line)
            if mn:
                name = _SYSCALL_WITNESS_ALIASES.get(mn.group(1), mn.group(1))
            else:  # un-enriched log: map the raw syscall number for the witnesses
                mnum = _AUDITD_NUM_RE.search(line)
                name = _AUDITD_NUM_TO_NAME.get(mnum.group(1)) if mnum else None
            if name in witness_syscalls:
                witness += 1
    return len(pids), edges, witness


# LTTng CTF trace decoded to text by babeltrace2. One event per line:
#   [12:00:14.316728539] (+0.000003234) fedora syscall_entry_openat: \
#       { cpu_id = 1 }, { pid = 103861 }, { dfd = -100, filename = "...", ... }
# Each event line is one edge; the "pid = <n>" context (enabled with
# `lttng add-context -t pid`) gives the node. The witness is the syscall_ENTRY
# events of the witness syscalls — entry, NOT exit: a clone's exit event fires in
# both the parent and the child, which would double-count the fork. The event name
# is the "<name>: {" token; syscall-name variants are normalised (openat->open,
# accept4->accept, ...) via _SYSCALL_WITNESS_ALIASES.
_LTTNG_EVENT_RE = re.compile(r"\s([A-Za-z0-9_]+):\s\{")
_LTTNG_PID_RE = re.compile(r"\bpid = (\d+)")
_LTTNG_ENTRY_PREFIX = "syscall_entry_"


def count_lttng(path, witness_syscalls):
    pids = set()
    edges = 0
    witness = 0
    with open(path, "r", errors="replace") as fh:
        for line in fh:
            m = _LTTNG_EVENT_RE.search(line)
            if not m:
                continue
            edges += 1  # one trace event == one edge
            name = m.group(1)
            mp = _LTTNG_PID_RE.search(line)
            if mp:
                pids.add(mp.group(1))
            if name.startswith(_LTTNG_ENTRY_PREFIX):
                sc = name[len(_LTTNG_ENTRY_PREFIX):]
                sc = _SYSCALL_WITNESS_ALIASES.get(sc, sc)
                if sc in witness_syscalls:
                    witness += 1
    return len(pids), edges, witness


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("graph", help="path to the captured provenance/audit log")
    parser.add_argument(
        "--context",
        choices=tuple(CONTEXT_WITNESS),
        help="activity context; selects the witness relations (CONTEXT_WITNESS)",
    )
    parser.add_argument(
        "--witness",
        default="",
        help="override: comma-separated relation/syscall names to treat as the witness",
    )
    parser.add_argument(
        "--format",
        choices=("json", "eaudit", "auditd", "lttng"),
        default="json",
        help="input format: 'json' (CamFlow/ConProv/ProvBPF/SPADE), 'eaudit', 'auditd', or 'lttng'",
    )
    args = parser.parse_args()
    # Resolve the witness relation set: explicit --witness overrides; otherwise
    # it is derived from --context using this script's CONTEXT_WITNESS table.
    if args.witness:
        relations = tuple(w.strip() for w in args.witness.split(",") if w.strip())
    elif args.context:
        relations = CONTEXT_WITNESS[args.context]
    else:
        relations = ()
    witness = set(relations)
    try:
        if args.format == "eaudit":
            nodes, edges, wit = count_eaudit(args.graph, witness)
        elif args.format == "auditd":
            nodes, edges, wit = count_auditd(args.graph, witness)
        elif args.format == "lttng":
            nodes, edges, wit = count_lttng(args.graph, witness)
        else:
            nodes, edges, wit = count(args.graph, witness)
    except FileNotFoundError:
        print(f"ERROR: graph not found: {args.graph}", file=sys.stderr)
        sys.exit(1)
    # Machine-readable line consumed by benchmark.sh:
    #   nodes,edges,witness,<';'-joined witness relation names>
    print(f"{nodes},{edges},{wit},{';'.join(relations)}")


if __name__ == "__main__":
    main()
