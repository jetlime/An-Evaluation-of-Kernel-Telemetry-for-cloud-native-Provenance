#define O_CREAT 0100

struct event {
	__u64 ts;
	pid_t pid;
	__u32 tid;
	uid_t uid;
	char comm[16];
	__u64 cgroup_id;
	char socket_filename[16];
	__u32 socket_owner;
	uint socket_f_mode;
	uint socket_f_flags;
	int socket_state;
	short socket_type;
	unsigned long socket_flags;
};

#define FUNC_BODY()									\
	struct event event = {};				\
	return handle_event(ctx, &event);


#define BENCH_KPROBE(interface) \
	SEC("kprobe/" #interface) \
	int BPF_KPROBE(kprobe_##interface) \
	{ \
		FUNC_BODY(); \
	}

#define BENCH_LSM(interface) \
	SEC("lsm/" #interface) \
	int BPF_PROG(lsm_##interface) \
	{ \
		FUNC_BODY(); \
	}

#define BENCH_TRACEPOINT(interface) \
	SEC("tracepoint/syscalls/sys_enter_" #interface) \
	int tracepoint__syscalls_sys_enter_##interface(struct syscall_trace_enter* ctx) \
	{ \
		FUNC_BODY(); \
	} 

#define BENCH_TRACING(interface) \
	SEC("fentry/" #interface) \
	int BPF_PROG(tracing_##interface) \
	{ \
		FUNC_BODY(); \
	}

/* ---------------------------------------------------------------------------
 * In-program cgroup filtering (the filtering-location benchmark's "in" method).
 *
 * The program runs for EVERY event but compares the originating cgroup id with
 * a target id (stored at key 0 of the `cgroups` map by the loader) and returns
 * early otherwise — so the filtering instructions execute on every event, the
 * cost this method is meant to price. Used at the LSM tracing location:
 * kprobe/tracing attach to the security_ functions, the LSM program to the LSM
 * interface directly (see helpers/shared_maps.h for the `cgroups` map).
 */
#define FILTER_CGROUP_BODY() \
	__u64 _cgid = bpf_get_current_cgroup_id(); \
	__u32 _key = 0; \
	__u64 *_target = bpf_map_lookup_elem(&cgroups, &_key); \
	if (_target && *_target == _cgid) { \
		struct event event = {}; \
		return handle_event(ctx, &event); \
	} \
	return 0;

#define BENCH_KPROBE_CGFILTER(interface) \
	SEC("kprobe/" #interface) \
	int BPF_KPROBE(kprobe_##interface) \
	{ \
		FILTER_CGROUP_BODY(); \
	}

#define BENCH_TRACING_CGFILTER(interface) \
	SEC("fentry/" #interface) \
	int BPF_PROG(tracing_##interface) \
	{ \
		FILTER_CGROUP_BODY(); \
	}

/* ---------------------------------------------------------------------------
 * Entry+return variants (the *_ret programs).
 *
 * At the system-call location an entry hook alone cannot tell whether the
 * event actually took place: the call can still be refused by an LSM or fail
 * later in the kernel (bad argument, permission, resource limit). A faithful
 * syscall-location tracer therefore instruments BOTH ends — the entrance for
 * the arguments (only visible there) and the return for the outcome — and
 * correlates them. These macros implement that pattern so the benchmark can
 * price it: the entry program marks the current thread in a hash map (and
 * emits the event exactly like the entry-only variant, so the delta against
 * that variant isolates the return-tracing cost), and the exit program emits
 * a completion event only for marked threads, unmarking them. Every traced
 * return pays at least the map lookup; matched ones also pay the delete +
 * event output. This applies at both tracing locations: at the system-call
 * location (the *_ret programs, hooking the syscall entry/exit) and at the LSM
 * location (the *_security_ret programs, hooking a security_ function's
 * entry/return), since an LSM can refuse the operation from inside that hook.
 *
 * AWAITING_RET_MAP must appear once per *_ret object file (it is not in
 * shared_maps.h so the entry-only programs do not carry an unused map).
 */

#define AWAITING_RET_MAP \
	struct { \
		__uint(type, BPF_MAP_TYPE_HASH); \
		__type(key, __u32); \
		__type(value, __u8); \
		__uint(max_entries, 10240); \
	} awaiting_ret SEC(".maps");

#define MARK_AWAITING_RET() \
	{ \
		__u32 _tid = (__u32)bpf_get_current_pid_tgid(); \
		__u8 _one = 1; \
		bpf_map_update_elem(&awaiting_ret, &_tid, &_one, BPF_ANY); \
	}

/* Function body of an exit program: emit iff this thread's entry matched. */
#define EMIT_IF_AWAITING_RET() \
	__u32 _tid = (__u32)bpf_get_current_pid_tgid(); \
	if (bpf_map_lookup_elem(&awaiting_ret, &_tid)) { \
		bpf_map_delete_elem(&awaiting_ret, &_tid); \
		struct event event = {}; \
		return handle_event(ctx, &event); \
	} \
	return 0;

/* Entry body shared by the _RET macros: mark, then emit like FUNC_BODY(). */
#define FUNC_BODY_MARK_RET() \
	struct event event = {}; \
	MARK_AWAITING_RET(); \
	return handle_event(ctx, &event);

/* Standalone exit programs, for files whose entry programs are hand-written
 * (the file context filters on O_CREAT before marking). */
#define BENCH_KRETPROBE_EXIT(interface) \
	SEC("kretprobe/" #interface) \
	int BPF_KRETPROBE(kretprobe_##interface) \
	{ \
		EMIT_IF_AWAITING_RET(); \
	}

#define BENCH_TRACEPOINT_EXIT(interface) \
	SEC("tracepoint/syscalls/sys_exit_" #interface) \
	int tracepoint__syscalls_sys_exit_##interface(struct syscall_trace_exit* ctx) \
	{ \
		EMIT_IF_AWAITING_RET(); \
	}

#define BENCH_TRACING_EXIT(interface) \
	SEC("fexit/" #interface) \
	int BPF_PROG(tracing_exit_##interface) \
	{ \
		EMIT_IF_AWAITING_RET(); \
	}

/* Combined entry+return instrumentation of one syscall. */
#define BENCH_KPROBE_RET(interface) \
	SEC("kprobe/" #interface) \
	int BPF_KPROBE(kprobe_##interface) \
	{ \
		FUNC_BODY_MARK_RET(); \
	} \
	BENCH_KRETPROBE_EXIT(interface)

#define BENCH_TRACEPOINT_RET(interface) \
	SEC("tracepoint/syscalls/sys_enter_" #interface) \
	int tracepoint__syscalls_sys_enter_##interface(struct syscall_trace_enter* ctx) \
	{ \
		FUNC_BODY_MARK_RET(); \
	} \
	BENCH_TRACEPOINT_EXIT(interface)

#define BENCH_TRACING_RET(interface) \
	SEC("fentry/" #interface) \
	int BPF_PROG(tracing_##interface) \
	{ \
		FUNC_BODY_MARK_RET(); \
	} \
	BENCH_TRACING_EXIT(interface)

#define LICENSE() char LICENSE[] SEC("license") = "GPL";