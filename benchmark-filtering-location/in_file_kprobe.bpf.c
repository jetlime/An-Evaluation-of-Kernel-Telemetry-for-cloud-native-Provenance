#include <vmlinux.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "program_type_benchmark.h"
#include "shared_maps.h"
#include "shared_khelpers.h"

SEC("kprobe/__x64_sys_open")
int BPF_KPROBE(trace_sys_open)
{
    struct pt_regs *regs = PT_REGS_SYSCALL_REGS(ctx);
    int flags;
    bpf_probe_read_kernel(&flags, sizeof(flags), &PT_REGS_PARM2_SYSCALL(regs));
    if (flags & O_CREAT) {
        __u64 cgroup_id = bpf_get_current_cgroup_id();
        __u32 key = 0;
        __u64 *stored_cgroup_id = bpf_map_lookup_elem(&cgroups, &key);
        if (stored_cgroup_id && *stored_cgroup_id == cgroup_id) {
            struct event event = {};
            return handle_event_kprobe(ctx, &event);
        }
    }
    return 0;
}

SEC("kprobe/__x64_sys_creat")
int BPF_KPROBE(trace_sys_creat)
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

SEC("kprobe/__x64_sys_openat")
int BPF_KPROBE(trace_sys_openat)
{
    struct pt_regs *regs = PT_REGS_SYSCALL_REGS(ctx);
    int flags;
    bpf_probe_read_kernel(&flags, sizeof(flags), &PT_REGS_PARM3_SYSCALL(regs));
    if (flags & O_CREAT) {
        __u64 cgroup_id = bpf_get_current_cgroup_id();
        __u32 key = 0;
        __u64 *stored_cgroup_id = bpf_map_lookup_elem(&cgroups, &key);
        if (stored_cgroup_id && *stored_cgroup_id == cgroup_id) {
            struct event event = {};
            return handle_event_kprobe(ctx, &event);
        }
    }
    return 0;
}

SEC("kprobe/__x64_sys_openat2")
int BPF_KPROBE(trace_sys_openat2)
{
    struct pt_regs *regs = PT_REGS_SYSCALL_REGS(ctx);
    
    struct open_how how = {};
    struct open_how *user_how ;
    bpf_probe_read_kernel(&user_how, sizeof(user_how), &PT_REGS_PARM3_SYSCALL(regs));
    
	if (bpf_core_read(&how, sizeof(how), user_how) == 0) {
        if (how.flags & O_CREAT) {
            __u64 cgroup_id = bpf_get_current_cgroup_id();
            __u32 key = 0;
            __u64 *stored_cgroup_id = bpf_map_lookup_elem(&cgroups, &key);
            if (stored_cgroup_id && *stored_cgroup_id == cgroup_id) {
                struct event event = {};
                return handle_event_kprobe(ctx, &event);
            }
        }
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
