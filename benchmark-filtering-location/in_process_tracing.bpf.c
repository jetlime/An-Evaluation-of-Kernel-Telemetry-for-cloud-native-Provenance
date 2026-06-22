#include <vmlinux.h>
#include <bpf/bpf_tracing.h>
#include "program_type_benchmark.h"
#include "shared_maps.h"
#include "shared_khelpers.h"

/* In-BPF cgroup filtering at the LSM tracing location: a tracing (fentry)
 * program on the security_ function semantically equivalent to the process LSM
 * interface (Table tab:traced_interfaces), filtering by cgroup id in-program.
 * Kernel threads live in the root cgroup, so the cgroup filter excludes them
 * without the explicit PF_KTHREAD sieve the native LSM program needs. */
BENCH_TRACING_CGFILTER(security_task_alloc)

char LICENSE[] SEC("license") = "GPL";
