#include <vmlinux.h>
#include <bpf/bpf_tracing.h>
#include "program_type_benchmark.h"
#include "shared_maps.h"
#include "shared_khelpers.h"

SEC("tracepoint/syscalls/sys_enter_creat")
int tracepoint__syscalls__sys_enter_creat(struct syscall_trace_enter* ctx)
{
    __u64 cgroup_id = bpf_get_current_cgroup_id();
    __u32 key = 0;
   	__u64 *stored_cgroup_id = bpf_map_lookup_elem(&cgroups, &key);
    if (stored_cgroup_id && *stored_cgroup_id == cgroup_id) {
        struct event event = {};
        return handle_event_tracepoint(ctx, &event);
    }
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_open")
int tracepoint__syscalls__sys_enter_open(struct syscall_trace_enter* ctx)
{
    int flags = ctx->args[1];
    if (flags & O_CREAT) {
        __u64 cgroup_id = bpf_get_current_cgroup_id();
        __u32 key = 0;
        __u64 *stored_cgroup_id = bpf_map_lookup_elem(&cgroups, &key);
        if (stored_cgroup_id && *stored_cgroup_id == cgroup_id) {
            struct event event = {};
            return handle_event_tracepoint(ctx, &event);
        }
    }
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int tracepoint__syscalls__sys_enter_openat(struct syscall_trace_enter* ctx)
{
    int flags = ctx->args[2];
    if (flags & O_CREAT) {
        __u64 cgroup_id = bpf_get_current_cgroup_id();
        __u32 key = 0;
        __u64 *stored_cgroup_id = bpf_map_lookup_elem(&cgroups, &key);
        if (stored_cgroup_id && *stored_cgroup_id == cgroup_id) {
            struct event event = {};
            return handle_event_tracepoint(ctx, &event);
        }
    }
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat2")
int tracepoint__syscalls__sys_enter_openat2(struct syscall_trace_enter* ctx)
{
    struct open_how how = {};
    struct open_how *user_how = (struct open_how *)ctx->args[2];
	bpf_probe_read_user(&how, sizeof(how), user_how);
    if (how.flags & O_CREAT) {
        __u64 cgroup_id = bpf_get_current_cgroup_id();
        __u32 key = 0;
        __u64 *stored_cgroup_id = bpf_map_lookup_elem(&cgroups, &key);
        if (stored_cgroup_id && *stored_cgroup_id == cgroup_id) {
            struct event event = {};
            return handle_event_tracepoint(ctx, &event);
        }
    }
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
