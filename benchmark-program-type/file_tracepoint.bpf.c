#include "common_shared_headers.h"

BENCH_TRACEPOINT(creat)

SEC("tracepoint/syscalls/sys_enter_open")
int tracepoint__syscalls__sys_enter_open(struct syscall_trace_enter* ctx)
{
    struct event event = {};
	int flags = ctx->args[1];
    if (flags & O_CREAT) {
        return handle_event(ctx, &event);
    }
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int tracepoint__syscalls__sys_enter_openat(struct syscall_trace_enter* ctx)
{
    struct event event = {};
	int flags = ctx->args[2];
    if (flags & O_CREAT) {
        return handle_event(ctx, &event);
    }
    return 0;
}

// flag version
SEC("tracepoint/syscalls/sys_enter_openat2")
int tracepoint__syscalls__sys_enter_openat2(struct syscall_trace_enter* ctx)
{
    struct event event = {};
	__u64 flags = 0;
    struct open_how *user_how = (struct open_how *)ctx->args[2];
    if (bpf_core_read(&flags, sizeof(flags), &user_how->flags) == 0) {
        if (flags & O_CREAT) {
            return handle_event(ctx, &event);
        }
    }
	return 0;
}

// user how version
// SEC("tracepoint/syscalls/sys_enter_openat2")
// int tracepoint__syscalls__sys_enter_openat2(struct syscall_trace_enter* ctx)
// {
//     struct event event = {};
//     struct open_how how = {};
//     struct open_how *user_how = (struct open_how *)ctx->args[2];
//     bpf_probe_read_user(&how, sizeof(how), user_how);
//     if (how.flags & O_CREAT) {
//         return handle_event(ctx, &event);
//      }
//     return 0;
//  }

LICENSE()
