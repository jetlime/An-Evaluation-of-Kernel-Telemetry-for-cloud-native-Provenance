#include "common_shared_headers.h"

/* Entry+return variant of network_tracing_security: fentry marks, fexit emits
 * the outcome (see file_kprobe_security_ret.bpf.c). */

AWAITING_RET_MAP

BENCH_TRACING_RET(security_socket_accept)

LICENSE()
