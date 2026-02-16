#include <fcntl.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "btf_helpers.h"
#include "in_process_lsm.skel.h"
#include "shared_uhelpers.h"

int main(int argc, char **argv)
{
	if (argc != 2) {
        fprintf(stderr, "Usage: %s <cgroup_id> (the file descriptor of the cgroup directory)\n", argv[0]);
        return 1;
    }

	// Obtain cgroup fd
	int cgroup_fd = atoi(argv[1]);
	LIBBPF_OPTS(bpf_object_open_opts, opts);

	struct perf_buffer *pb = NULL;
	struct in_process_lsm_bpf *obj;
	int err;
	log_file = fopen("./traces/filter-in-bpf/process/lsm.log", "w");

	obj = in_process_lsm_bpf__open_opts(&opts);
	if (!obj) {
		fprintf(stderr, "failed to open BPF object\n");
		return 1;
	}

	err = bpf_object__load(obj->obj);
    if (err) {
        fprintf(stderr, "failed to load BPF object: %d\n", err);
        goto cleanup;
    }

	struct bpf_link *link = bpf_program__attach(obj->progs.in_bpf_lsm_process);
	if (!link) {
		fprintf(stderr, "failed to attach BPF program to cgroup\n");
		goto cleanup;
	}

	print_headers();

	int map_fd = bpf_map__fd(obj->maps.cgroups);
	if (map_fd < 0) {
		fprintf(stderr, "failed to get map fd\n");
		return 1;
	}

	int key = 0;
	int ret = bpf_map_update_elem(map_fd, &key, &cgroup_fd, BPF_ANY);
	if (ret < 0) {
		fprintf(stderr, "failed to update cgroup map: %s\n", strerror(errno));
		return 1;
	}


	/* setup event callbacks */
	pb = perf_buffer__new(bpf_map__fd(obj->maps.events), PERF_BUFFER_PAGES,
			      handle_event, handle_lost_events, NULL, NULL);
	if (!pb) {
		err = -errno;
		fprintf(stderr, "failed to open perf buffer: %d\n", err);
		goto cleanup;
	}

	if (signal(SIGINT, sig_int) == SIG_ERR) {
		fprintf(stderr, "can't set signal handler: %s\n", strerror(errno));
		err = 1;
		goto cleanup;
	}

	/* main: poll */
	while (!exiting) {
		err = perf_buffer__poll(pb, PERF_POLL_TIMEOUT_MS);
		if (err < 0 && err != -EINTR) {
			fprintf(stderr, "error polling perf buffer: %s\n", strerror(-err));
			goto cleanup;
		}
		/* reset err to return 0 if exiting */
		err = 0;
	}

cleanup:
	perf_buffer__free(pb);
	in_process_lsm_bpf__destroy(obj);
	
	/* Flush and close the log file */
	if (log_file) {
		fflush(log_file);
		fclose(log_file);
	}
	return err != 0;
}
