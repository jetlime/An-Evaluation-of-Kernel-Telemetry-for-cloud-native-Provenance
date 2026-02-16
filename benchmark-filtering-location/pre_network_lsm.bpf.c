#include <vmlinux.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_helpers.h>
#include "program_type_benchmark.h"
#include "shared_maps.h"
#include "shared_khelpers.h"


SEC("lsm_cgroup/socket_accept")
int BPF_PROG(lsm_network)
{
	struct event event = {};
	handle_event(ctx, &event);
	return 1;
}

char LICENSE[] SEC("license") = "GPL";
