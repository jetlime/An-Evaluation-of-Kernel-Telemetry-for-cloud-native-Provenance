#include "common_shared_headers.h"

/* Entry+return variant of file_tracepoint (see file_kprobe_ret.bpf.c): same
 * O_CREAT-filtered sys_enter_* programs, plus sys_exit_* programs emitting
 * the completion event for threads whose entrance matched. */

AWAITING_RET_MAP

BENCH_TRACEPOINT_RET(creat)

SEC("tracepoint/syscalls/sys_enter_open")
int tracepoint__syscalls__sys_enter_open(struct syscall_trace_enter* ctx)
{
    struct event event = {};
	int flags = ctx->args[1];
    if (flags & O_CREAT) {
        MARK_AWAITING_RET();
        return handle_event(ctx, &event);
    }
    return 0;
}

BENCH_TRACEPOINT_EXIT(open)

SEC("tracepoint/syscalls/sys_enter_openat")
int tracepoint__syscalls__sys_enter_openat(struct syscall_trace_enter* ctx)
{
    struct event event = {};
	int flags = ctx->args[2];
    if (flags & O_CREAT) {
        MARK_AWAITING_RET();
        return handle_event(ctx, &event);
    }
    return 0;
}

BENCH_TRACEPOINT_EXIT(openat)

SEC("tracepoint/syscalls/sys_enter_openat2")
int tracepoint__syscalls__sys_enter_openat2(struct syscall_trace_enter* ctx)
{
    struct event event = {};
	__u64 flags = 0;
    struct open_how *user_how = (struct open_how *)ctx->args[2];
    if (bpf_core_read(&flags, sizeof(flags), &user_how->flags) == 0) {
        if (flags & O_CREAT) {
            MARK_AWAITING_RET();
            return handle_event(ctx, &event);
        }
    }
	return 0;
}

BENCH_TRACEPOINT_EXIT(openat2)

LICENSE()
