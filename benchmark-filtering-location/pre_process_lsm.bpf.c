#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "program_type_benchmark.h"
#include "shared_maps.h"
#include "shared_khelpers.h"

SEC("lsm_cgroup/task_alloc")
int BPF_PROG(lsm_process, struct task_struct *task) {
    if (task->flags & PF_KTHREAD)
    {
        return 0;
    }
    struct event event = {};
	handle_event(ctx, &event);
    return 1;
}

char LICENSE[] SEC("license") = "GPL";
