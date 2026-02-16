#include <time.h>
#include <stdio.h>
#include <signal.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "program_type_benchmark.h"

static volatile sig_atomic_t exiting = 0;

void sig_int(int signo)
{
	printf("SIGINT received, exiting...\n");
	exiting = 1;
}

/* Tune the buffer size and wakeup rate. These settings cope with roughly
 * 50k opens/sec.
 */
#define PERF_BUFFER_PAGES	64
#define PERF_BUFFER_TIME_MS	10

/* Set the poll timeout when no events occur.*/
#define PERF_POLL_TIMEOUT_MS	100

FILE *log_file;

void handle_lost_events(void *ctx, int cpu, __u64 lost_cnt)
{
	fprintf(stderr, "Lost %llu events on CPU #%d!\n", lost_cnt, cpu);
}

void handle_event(void *ctx, int cpu, void *data, __u32 data_sz)
{
	struct event e;
	struct tm *tm;
	char ts[32];
	time_t t;

	/* Copy data as alignment in the perf buffer isn't guaranteed. */
	memcpy(&e, data, sizeof(e));

	/* prepare fields */
	time(&t);
	tm = localtime(&t);
	strftime(ts, sizeof(ts), "%H:%M:%S", tm);
	/* print output */
	fprintf(log_file, "%-8s ", ts);
	fprintf(log_file, "%-7d ", e.uid);
	fprintf(log_file, "%-7d ", e.tid);
	fprintf(log_file, "%-12d %-16s ", e.pid, e.comm);
	fprintf(log_file, "%-10lld\n", e.cgroup_id);
	fflush(log_file);
}

void handle_event_network(void *ctx, int cpu, void *data, __u32 data_sz)
{
	struct event e;
	struct tm *tm;
	char ts[32];
	time_t t;

	/* Copy data as alignment in the perf buffer isn't guaranteed. */
	memcpy(&e, data, sizeof(e));

	/* prepare fields */
	time(&t);
	tm = localtime(&t);
	strftime(ts, sizeof(ts), "%H:%M:%S", tm);
	/* print output */
	fprintf(log_file, "%-8s ", ts);
	fprintf(log_file, "%-7d ", e.uid);
	fprintf(log_file, "%-7d ", e.tid);
	fprintf(log_file, "%-12d %-16s ", e.pid, e.comm);
	fprintf(log_file, "%-10lld ", e.cgroup_id);
	fprintf(log_file, "%-16s ", e.socket_filename);
	fprintf(log_file, "%-15u ", e.socket_owner);
	fprintf(log_file, "%-20u %-20u ", e.socket_f_mode, e.socket_f_flags);
	fprintf(log_file, "%-20d %-20hu %-20lu\n", e.socket_state, e.socket_type, e.socket_flags);
	fflush(log_file);
}

/* print headers */
static inline void print_headers() {
	fprintf(log_file, "%-8s ", "TIME");
	fprintf(log_file, "%-7s ", "UID");
	fprintf(log_file, "%-7s ", "TID");
	fprintf(log_file, "%-12s %-16s ", "PID", "COMM");
	fprintf(log_file, "%-10s", "CGROUP");
	fprintf(log_file, "\n");
}

static inline void print_headers_network() {
	fprintf(log_file, "%-8s ", "TIME");
	fprintf(log_file, "%-7s ", "UID");
	fprintf(log_file, "%-7s ", "TID");
	fprintf(log_file, "%-12s %-16s ", "PID", "COMM");
	fprintf(log_file, "%-10s ", "CGROUP");
	fprintf(log_file, "%-16s ", "SOCKET FILE NAME");
	fprintf(log_file, "%-15s ", "SOCKET OWNER");
	fprintf(log_file, "%-20s %-20s ", "SOCKET FILE MODE", "SOCKET FILE FLAGS");
	fprintf(log_file, "%-20s %-20s %-20s", "SOCKET STATE", "SOCKET TYPE", "SOCKET FLAGS");
	fprintf(log_file, "\n");
}

void get_prog_tag(struct bpf_program *prog)
{
	struct bpf_prog_info info = {};
    __u32 info_len = sizeof(info);
    int fd;
	int err;

    fd = bpf_program__fd(prog);
    if (fd < 0) {
        fprintf(stderr, "Failed to get BPF program fd\n");
		return;
    }

    err = bpf_obj_get_info_by_fd(fd, &info, &info_len);
    if (err) {
        perror("bpf_obj_get_info_by_fd");
        return;
    }

    for (int i = 0; i < BPF_TAG_SIZE; i++)
	{
        printf("%02x", info.tag[i]);
	}
	fflush(stdout);
}