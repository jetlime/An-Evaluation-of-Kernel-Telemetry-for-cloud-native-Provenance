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

#define LICENSE() char LICENSE[] SEC("license") = "GPL";