#!/bin/bash
# Process activity context (same settings as ../../benchmark-program-type).
# Forks $iter short-lived processes; each fork is one clone()+execve() pair,
# making clone() the natural log-loss witness for this context.
#
# Optional SHBM_DELAY (fractional seconds) pauses after each fork to stretch the
# run over a larger time window (the "slowdown" sweep) without changing the fork
# count, so the witness ground truth is unchanged while the event rate drops.
# The pause MUST NOT itself fork: /bin/sleep would emit its own clone()+execve()
# and double the witness. Instead we `read -t` on a fifo opened read-write — it
# never reaches EOF and never receives data, so the builtin blocks for exactly
# the timeout then returns non-zero, all without spawning a process.
iter=50000
delay="${SHBM_DELAY:-0}"

if [ "$delay" != "0" ]; then
    _fifo=$(mktemp -u)
    mkfifo "$_fifo"
    exec 9<>"$_fifo"   # read-write: no EOF, no data -> read -t just times out
    rm -f "$_fifo"     # unlink the name; fd 9 stays valid
fi

helper() {
    for (( i=0; i < $iter; i++ )); do
        /bin/echo $i > /dev/null
        [ "$delay" != "0" ] && read -t "$delay" -u 9 _ 2>/dev/null
    done
}

helper &
wait
exit 0
