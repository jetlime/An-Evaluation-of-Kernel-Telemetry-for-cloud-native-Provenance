#include "common_shared_headers.h"


SEC("kprobe/__x64_sys_open")
int BPF_KPROBE(trace_sys_open)
{
    struct event event = {};
    struct pt_regs *regs = PT_REGS_SYSCALL_REGS(ctx);
    int flags;
    bpf_probe_read_kernel(&flags, sizeof(flags), &PT_REGS_PARM2_SYSCALL(regs));
    if (flags & O_CREAT) {
        return handle_event(ctx, &event);
    }
    return 0;
}

BENCH_KPROBE(__x64_sys_creat)

SEC("kprobe/__x64_sys_openat")
int BPF_KPROBE(trace_sys_openat)
{
    struct event event = {};
    struct pt_regs *regs = PT_REGS_SYSCALL_REGS(ctx);
    int flags;
    bpf_probe_read_kernel(&flags, sizeof(flags), &PT_REGS_PARM3_SYSCALL(regs));
    if (flags & O_CREAT) {
        return handle_event(ctx, &event);
    }
    return 0;
}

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
            return handle_event(ctx, &event);
        }
    }
    return 0;
}

LICENSE()

