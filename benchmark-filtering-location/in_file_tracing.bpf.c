#include <vmlinux.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "program_type_benchmark.h"
#include "shared_maps.h"
#include "shared_khelpers.h"

/* In-BPF cgroup filtering at the LSM tracing location: a tracing (fentry)
 * program on the security_ function semantically equivalent to the file LSM
 * interface (Table tab:traced_interfaces), filtering by cgroup id in-program. */
BENCH_TRACING_CGFILTER(security_inode_init_security)

char LICENSE[] SEC("license") = "GPL";
