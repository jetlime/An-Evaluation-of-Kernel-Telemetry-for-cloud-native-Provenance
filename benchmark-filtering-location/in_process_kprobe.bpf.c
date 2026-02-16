#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "program_type_benchmark.h"
#include "shared_maps.h"
#include "shared_khelpers.h"

SEC("kprobe/__x64_sys_clone")
int kprobe__kernel_clone(struct pt_regs *ctx)
{
	__u64 cgroup_id = bpf_get_current_cgroup_id();
    __u32 key = 0;
   	__u64 *stored_cgroup_id = bpf_map_lookup_elem(&cgroups, &key);
    if (stored_cgroup_id && *stored_cgroup_id == cgroup_id) {
		struct event event = {};
		return handle_event_kprobe(ctx, &event);
	}
	return 0;
}

SEC("kprobe/__x64_sys_clone3")
int kprobe__kernel_clone3(struct pt_regs *ctx)
{
	__u64 cgroup_id = bpf_get_current_cgroup_id();
    __u32 key = 0;
   	__u64 *stored_cgroup_id = bpf_map_lookup_elem(&cgroups, &key);
    if (stored_cgroup_id && *stored_cgroup_id == cgroup_id) {
		struct event event = {};
		return handle_event_kprobe(ctx, &event);
	}
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
