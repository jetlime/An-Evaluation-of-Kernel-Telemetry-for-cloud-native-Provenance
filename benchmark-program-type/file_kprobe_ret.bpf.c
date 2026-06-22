#include "common_shared_headers.h"

/* Entry+return variant of file_kprobe: the entry programs are identical to
 * the entry-only ones (same O_CREAT filter, same event emission) but mark the
 * thread in awaiting_ret when they match, and a kretprobe on each syscall
 * emits the completion event for marked threads — the correlation a real
 * syscall-location tracer needs to know the open actually took place. */

AWAITING_RET_MAP

SEC("kprobe/__x64_sys_open")
int BPF_KPROBE(trace_sys_open)
{
    struct event event = {};
    struct pt_regs *regs = PT_REGS_SYSCALL_REGS(ctx);
    int flags;
    bpf_probe_read_kernel(&flags, sizeof(flags), &PT_REGS_PARM2_SYSCALL(regs));
    if (flags & O_CREAT) {
        MARK_AWAITING_RET();
        return handle_event(ctx, &event);
    }
    return 0;
}

BENCH_KRETPROBE_EXIT(__x64_sys_open)

BENCH_KPROBE_RET(__x64_sys_creat)

SEC("kprobe/__x64_sys_openat")
int BPF_KPROBE(trace_sys_openat)
{
    struct event event = {};
    struct pt_regs *regs = PT_REGS_SYSCALL_REGS(ctx);
    int flags;
    bpf_probe_read_kernel(&flags, sizeof(flags), &PT_REGS_PARM3_SYSCALL(regs));
    if (flags & O_CREAT) {
        MARK_AWAITING_RET();
        return handle_event(ctx, &event);
    }
    return 0;
}

BENCH_KRETPROBE_EXIT(__x64_sys_openat)

SEC("kprobe/__x64_sys_openat2")
int BPF_KPROBE(trace_sys_openat2)
{
    struct event event = {};
    struct pt_regs *regs = PT_REGS_SYSCALL_REGS(ctx);

    struct open_how how = {};
    struct open_how *user_how ;
    bpf_probe_read_kernel(&user_how, sizeof(user_how), &PT_REGS_PARM3_SYSCALL(regs));

	if (bpf_core_read(&how, sizeof(how), user_how) == 0) {
        if (how.flags & O_CREAT) {
            MARK_AWAITING_RET();
            return handle_event(ctx, &event);
        }
    }
    return 0;
}

BENCH_KRETPROBE_EXIT(__x64_sys_openat2)

LICENSE()
