#ifndef __SHARED_HELPERS_H__
#define __SHARED_HELPERS_H__

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "shared_maps.h"

#define PF_KTHREAD		0x00200000	/* I am a kernel thread */

static __always_inline
int handle_event(void *ctx, struct event *event)
{
	event->cgroup_id = bpf_get_current_cgroup_id();
	u64 pid_tgid = bpf_get_current_pid_tgid();
	event->pid = pid_tgid & 0xFFFFFFFF;
    event->tid = pid_tgid >> 32;
	event->uid = bpf_get_current_uid_gid() >> 32;
	bpf_get_current_comm(&event->comm, sizeof(event->comm));
	bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
				event, sizeof(*event));
	return 0;
}

#endif // __SHARED_HELPERS_H__