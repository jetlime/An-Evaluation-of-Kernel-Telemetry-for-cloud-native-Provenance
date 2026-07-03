#include "common_shared_headers.h"

/* Entry+return variant of file_tracing_security (see
 * file_kprobe_security_ret.bpf.c): the fentry program marks the thread, an
 * fexit program emits the completion — pricing the return tracing an LSM-hook
 * tracer needs to know whether the operation was refused. */

AWAITING_RET_MAP

BENCH_TRACING_RET(security_inode_init_security)

LICENSE()
