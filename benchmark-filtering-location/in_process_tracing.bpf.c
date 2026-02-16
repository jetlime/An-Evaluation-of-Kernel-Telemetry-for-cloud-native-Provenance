#include <vmlinux.h>
#include <bpf/bpf_tracing.h>
#include "program_type_benchmark.h"
#include "shared_maps.h"
#include "shared_khelpers.h"


SEC("fentry/__x64_sys_clone")
int BPF_PROG(kernel_clone_enter)
{
	__u64 cgroup_id = bpf_get_current_cgroup_id();
    __u32 key = 0;
   	__u64 *stored_cgroup_id = bpf_map_lookup_elem(&cgroups, &key);
    if (stored_cgroup_id && *stored_cgroup_id == cgroup_id) {
		struct event event = {};
		return handle_event(ctx, &event);
	}
	return 0;
}

SEC("fentry/__x64_sys_clone3")
int BPF_PROG(kernel_clone3_enter)
{
	__u64 cgroup_id = bpf_get_current_cgroup_id();
    __u32 key = 0;
   	__u64 *stored_cgroup_id = bpf_map_lookup_elem(&cgroups, &key);
    if (stored_cgroup_id && *stored_cgroup_id == cgroup_id) {
		struct event event = {};
		return handle_event(ctx, &event);
	}
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
