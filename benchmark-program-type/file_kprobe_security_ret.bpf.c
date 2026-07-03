#include "common_shared_headers.h"

/* Entry+return variant of file_kprobe_security: at the LSM location the
 * security_ hook can still refuse the operation, so a faithful tracer reads
 * the outcome from the hook's RETURN. The entry kprobe marks the thread (and
 * emits like the entry-only variant, so the delta isolates the return-tracing
 * cost) and a kretprobe emits the completion for marked threads. */

AWAITING_RET_MAP

BENCH_KPROBE_RET(security_inode_init_security)

LICENSE()
