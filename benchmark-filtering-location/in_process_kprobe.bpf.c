#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "program_type_benchmark.h"
#include "shared_maps.h"
#include "shared_khelpers.h"

/* In-BPF cgroup filtering at the LSM tracing location: a kprobe on the
 * security_ function semantically equivalent to the process LSM interface
 * (Table tab:traced_interfaces), filtering events by cgroup id in-program.
 * Kernel threads live in the root cgroup, so the cgroup filter excludes them
 * without the explicit PF_KTHREAD sieve the native LSM program needs. */
BENCH_KPROBE_CGFILTER(security_task_alloc)

char LICENSE[] SEC("license") = "GPL";
