/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 TraceTree Authors */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <signal.h>
#include <errno.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include "events.h"
#include "tracetree.skel.h"

static volatile sig_atomic_t exiting = 0;

static void sig_handler(int sig)
{
    (void)sig;
    exiting = 1;
}

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
    if (level == LIBBPF_DEBUG)
        return 0;
    return vfprintf(stderr, format, args);
}

/*
 * Ring buffer sample callback:
 * Stream exact fixed-size binary event records directly to stdout.
 * Python decodes them with monitor.ebpf_schema.decode_event().
 */
static int handle_event(void *ctx, void *data, size_t data_sz)
{
    (void)ctx;
    if (data_sz < sizeof(struct tracetree_event_header)) {
        fprintf(stderr, "[loader] Received truncated event (%zu bytes)\n", data_sz);
        return 0;
    }

    const struct tracetree_event_header *hdr = (const struct tracetree_event_header *)data;
    if (hdr->version != TRACETREE_EVENT_VERSION) {
        fprintf(stderr, "[loader] Version mismatch: got %u, expected %u\n",
                hdr->version, TRACETREE_EVENT_VERSION);
        return 0;
    }

    if (hdr->size != data_sz) {
        fprintf(stderr, "[loader] Event size mismatch: hdr specifies %u, got %zu\n",
                hdr->size, data_sz);
        return 0;
    }

    size_t written = fwrite(data, 1, data_sz, stdout);
    if (written < data_sz) {
        fprintf(stderr, "[loader] Short write to stdout: %zu / %zu bytes\n", written, data_sz);
        return -1;
    }
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv)
{
    const char *cgroup_str = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--cgroup-id") == 0 || strcmp(argv[i], "-c") == 0) {
            if (i + 1 < argc) {
                cgroup_str = argv[++i];
            } else {
                fprintf(stderr, "Error: %s requires a 64-bit cgroup id argument\n", argv[i]);
                return 1;
            }
        } else if (strncmp(argv[i], "--cgroup-id=", 12) == 0) {
            cgroup_str = argv[i] + 12;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            fprintf(stderr, "Usage: %s [--cgroup-id <id>] [<cgroup_id>]\n", argv[0]);
            fprintf(stderr, "  --cgroup-id, -c: 64-bit integer representing target container cgroup v2\n");
            return 0;
        } else if (argv[i][0] != '-') {
            /* Positional argument */
            cgroup_str = argv[i];
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            fprintf(stderr, "Usage: %s [--cgroup-id <id>] [<cgroup_id>]\n", argv[0]);
            return 1;
        }
    }

    if (!cgroup_str) {
        fprintf(stderr, "Usage: %s [--cgroup-id <id>] [<cgroup_id>]\n", argv[0]);
        fprintf(stderr, "  cgroup_id: 64-bit integer representing target container cgroup v2\n");
        return 1;
    }

    char *endptr = NULL;
    errno = 0;
    uint64_t cgroup_id = strtoull(cgroup_str, &endptr, 0);
    if (errno != 0 || *endptr != '\0') {
        fprintf(stderr, "Invalid cgroup_id '%s': must be a valid 64-bit unsigned integer\n", cgroup_str);
        return 1;
    }

    libbpf_set_print(libbpf_print_fn);

    /* Handle termination signals for clean shutdown */
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    struct tracetree_bpf *skel = tracetree_bpf__open();
    if (!skel) {
        fprintf(stderr, "Failed to open BPF skeleton\n");
        return 1;
    }

    int err = tracetree_bpf__load(skel);
    if (err) {
        fprintf(stderr, "Failed to load BPF skeleton: %d (%s)\n", err, strerror(-err));
        goto cleanup_skel;
    }

    /* Write target cgroup ID to scope map before attaching */
    int scope_map_fd = bpf_map__fd(skel->maps.cgroup_scope_map);
    if (scope_map_fd < 0) {
        fprintf(stderr, "Failed to get cgroup_scope_map fd\n");
        err = 1;
        goto cleanup_skel;
    }

    uint8_t scope_val = 1;
    err = bpf_map_update_elem(scope_map_fd, &cgroup_id, &scope_val, BPF_ANY);
    if (err) {
        fprintf(stderr, "Failed to insert cgroup_id %llu into scope map: %d (%s)\n",
                (unsigned long long)cgroup_id, err, strerror(errno));
        goto cleanup_skel;
    }

    err = tracetree_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "Failed to attach BPF skeleton: %d (%s)\n", err, strerror(-err));
        goto cleanup_skel;
    }

    int rb_fd = bpf_map__fd(skel->maps.events);
    if (rb_fd < 0) {
        fprintf(stderr, "Failed to get events ring buffer fd\n");
        err = 1;
        goto cleanup_skel;
    }

    struct ring_buffer *rb = ring_buffer__new(rb_fd, handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        err = 1;
        goto cleanup_skel;
    }

    fprintf(stderr, "[loader] Attached and monitoring cgroup %llu. Streaming events to stdout...\n",
            (unsigned long long)cgroup_id);

    while (!exiting) {
        err = ring_buffer__poll(rb, 100 /* timeout ms */);
        if (err == -EINTR) {
            continue;
        }
        if (err < 0) {
            fprintf(stderr, "Error polling ring buffer: %d (%s)\n", err, strerror(-err));
            break;
        }
    }

    fprintf(stderr, "[loader] Shutting down cleanly...\n");
    ring_buffer__free(rb);
    tracetree_bpf__destroy(skel);
    return 0;

cleanup_skel:
    tracetree_bpf__destroy(skel);
    return err ? 1 : 0;
}
