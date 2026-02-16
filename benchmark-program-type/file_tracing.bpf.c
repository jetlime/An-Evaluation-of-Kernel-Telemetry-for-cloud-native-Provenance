#include "common_shared_headers.h"

BENCH_TRACING(__x64_sys_creat)

SEC("fentry/__x64_sys_open")
int BPF_PROG(tracing___x64_sys_open, struct pt_regs *regs)
{
	struct event event = {};
    int flags = (int) PT_REGS_PARM2_SYSCALL(regs);
    if (flags & O_CREAT) {
        return handle_event(ctx, &event);
    }
    return 0;
}

SEC("fentry/__x64_sys_openat")
int BPF_PROG(tracing___x64_sys_openat, struct pt_regs *regs)
{
	struct event event = {};
    int flags = (int) PT_REGS_PARM3_SYSCALL(regs);
    if (flags & O_CREAT) {
		return handle_event(ctx, &event);
    }
    return 0;
}

SEC("fentry/__x64_sys_openat2")
int BPF_PROG(tracing___x64_sys_openat2, struct pt_regs *regs)
{
    struct event event = {};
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
