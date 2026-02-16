#include <vmlinux.h>
#include <bpf/bpf_tracing.h>
#include "program_type_benchmark.h"
#include "shared_maps.h"
#include "shared_khelpers.h"

SEC("lsm_cgroup/inode_init_security")
int BPF_PROG(lsm_file){
	struct event event = {};
	handle_event(ctx, &event);
	return 1;
}

char LICENSE[] SEC("license") = "GPL";
