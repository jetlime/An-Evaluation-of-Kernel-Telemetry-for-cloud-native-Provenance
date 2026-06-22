#include <vmlinux.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_helpers.h>
#include "program_type_benchmark.h"
#include "shared_maps.h"
#include "shared_khelpers.h"

/* In-BPF cgroup filtering at the LSM tracing location: a tracing (fentry)
 * program on the security_ function semantically equivalent to the network LSM
 * interface (Table tab:traced_interfaces), filtering by cgroup id in-program. */
BENCH_TRACING_CGFILTER(security_socket_accept)

char LICENSE[] SEC("license") = "GPL";
