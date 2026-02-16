#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "program_type_benchmark.h"
#include "shared_maps.h"
#include "shared_khelpers.h"

SEC("lsm/task_alloc")
int BPF_PROG(in_bpf_lsm_process, struct task_struct *task) {
    if (task->flags & PF_KTHREAD)
    {
        return 0;
    }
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
