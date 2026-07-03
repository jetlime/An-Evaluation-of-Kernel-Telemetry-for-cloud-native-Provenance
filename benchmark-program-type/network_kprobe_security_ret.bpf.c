#include "common_shared_headers.h"

/* Entry+return variant of network_kprobe_security: the security_ hook can
 * refuse the accept, so the kretprobe reads the outcome (see
 * file_kprobe_security_ret.bpf.c for the entry+return pattern). */

AWAITING_RET_MAP

BENCH_KPROBE_RET(security_socket_accept)

LICENSE()
