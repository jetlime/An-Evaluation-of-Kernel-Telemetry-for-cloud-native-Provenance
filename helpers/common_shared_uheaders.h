#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "btf_helpers.h"
#include "shared_uhelpers.h"

#define U_LOADER(context, program) \
    LIBBPF_OPTS(bpf_object_open_opts, opts); \
    struct perf_buffer *pb = NULL; \
    struct context##_##program##_bpf *obj; \
    int err; \
	log_file = fopen("./traces/" #context "/" #program ".log", "w"); \
    obj = context##_##program##_bpf__open_opts(&opts); \
    if (!obj) { \
        fprintf(stderr, "failed to open BPF object\n"); \
        return 1; \
    } \
    err = bpf_object__load(obj->obj); \
    if (err) { \
        fprintf(stderr, "failed to load BPF object: %d\n", err); \
        goto cleanup; \
    } \
    err = context##_##program##_bpf__attach(obj); \
    if (err) { \
        fprintf(stderr, "failed to attach BPF programs\n"); \
        goto cleanup; \
    } \
    print_headers(); \
    pb = perf_buffer__new(bpf_map__fd(obj->maps.events), PERF_BUFFER_PAGES, \
                  handle_event, handle_lost_events, NULL, NULL); \
    if (!pb) { \
        err = -errno; \
        fprintf(stderr, "failed to open perf buffer: %d\n", err); \
        goto cleanup; \
    } \
    if (signal(SIGINT, sig_int) == SIG_ERR) { \
        fprintf(stderr, "can't set signal handler: %s\n", strerror(errno)); \
        err = 1; \
        goto cleanup; \
    } \
    while (!exiting) { \
        err = perf_buffer__poll(pb, PERF_POLL_TIMEOUT_MS); \
        if (err < 0 && err != -EINTR) { \
            fprintf(stderr, "error polling perf buffer: %s\n", strerror(-err)); \
            goto cleanup; \
        } \
        err = 0; \
    } \
    goto cleanup;

#define CLEAN_UP(context, program) \
    perf_buffer__free(pb); \
	context##_##program##_bpf__destroy(obj); \
    if (log_file) { \
        fflush(log_file); \
        fclose(log_file); \
    } \
    return err != 0;
