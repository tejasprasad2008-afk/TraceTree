/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 TraceTree Authors */

#define _GNU_SOURCE
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <ctype.h>
#include <signal.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include "events.h"
#include "tracetree.skel.h"

#define TRACETREE_FRAME_MAGIC    0x54524345U /* "TRCE" LE */
#define TRACETREE_FRAME_HDR_SIZE 12U
#define TRACETREE_ATOMIC_BUF_SIZE 4096U

struct loader_ctx {
    bool raw_mode;
    bool io_error;
    uint64_t cgroup_id;
};

struct loader_cpu_drop_state {
    uint64_t drop_count;
    uint64_t window_start_ns;
    uint64_t window_end_ns;
    uint32_t reason_code;
    uint32_t _pad;
};

_Static_assert(sizeof(struct loader_cpu_drop_state) == 32, "loader_cpu_drop_state size mismatch");

static volatile sig_atomic_t exiting = 0;
static uint32_t crc32_table[256];
static bool crc32_table_ready = false;

static void crc32_init(void)
{
    if (crc32_table_ready)
        return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++) {
            if (c & 1U)
                c = 0xEDB88320U ^ (c >> 1);
            else
                c >>= 1;
        }
        crc32_table[i] = c;
    }
    crc32_table_ready = true;
}

static uint32_t crc32_ieee(const uint8_t *buf, size_t len)
{
    if (!crc32_table_ready)
        crc32_init();
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc = crc32_table[(crc ^ buf[i]) & 0xFFU] ^ (crc >> 8);
    }
    return crc ^ 0xFFFFFFFFU;
}

static void encode_u32_le(uint8_t *dst, uint32_t val)
{
    dst[0] = (uint8_t)(val & 0xFFU);
    dst[1] = (uint8_t)((val >> 8) & 0xFFU);
    dst[2] = (uint8_t)((val >> 16) & 0xFFU);
    dst[3] = (uint8_t)((val >> 24) & 0xFFU);
}

static uint64_t fallback_monotonic_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    }
    return 0;
}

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

static int emit_event(struct loader_ctx *lctx, const void *data, size_t data_sz)
{
    if (!lctx || !data || data_sz == 0) {
        return -EINVAL;
    }
    if (lctx->io_error) {
        return -EPIPE;
    }

    if (lctx->raw_mode) {
        errno = 0;
        size_t written = fwrite(data, 1, data_sz, stdout);
        if (written < data_sz || ferror(stdout) || fflush(stdout) != 0) {
            int saved = errno ? errno : EIO;
            int ret = (saved == EPIPE) ? -EPIPE : -EIO;
            fprintf(stderr, "[loader] Write error on stdout (raw): %s\n", strerror(saved));
            lctx->io_error = true;
            exiting = 1;
            return ret;
        }
        return 0;
    }

    if (data_sz > UINT32_MAX) {
        lctx->io_error = true;
        exiting = 1;
        return -EIO;
    }

    uint8_t hdr_buf[TRACETREE_FRAME_HDR_SIZE];
    uint32_t crc = crc32_ieee((const uint8_t *)data, data_sz);
    encode_u32_le(hdr_buf, TRACETREE_FRAME_MAGIC);
    encode_u32_le(hdr_buf + 4, (uint32_t)data_sz);
    encode_u32_le(hdr_buf + 8, crc);

    errno = 0;
    if (data_sz <= TRACETREE_ATOMIC_BUF_SIZE - TRACETREE_FRAME_HDR_SIZE) {
        uint8_t out_buf[TRACETREE_ATOMIC_BUF_SIZE];
        size_t total_sz = TRACETREE_FRAME_HDR_SIZE + data_sz;
        memcpy(out_buf, hdr_buf, TRACETREE_FRAME_HDR_SIZE);
        memcpy(out_buf + TRACETREE_FRAME_HDR_SIZE, data, data_sz);
        size_t written = fwrite(out_buf, 1, total_sz, stdout);
        if (written < total_sz || ferror(stdout) || fflush(stdout) != 0) {
            int saved = errno ? errno : EIO;
            int ret = (saved == EPIPE) ? -EPIPE : -EIO;
            fprintf(stderr, "[loader] Write error on stdout (framed): %s\n", strerror(saved));
            lctx->io_error = true;
            exiting = 1;
            return ret;
        }
    } else {
        size_t w1 = fwrite(hdr_buf, 1, TRACETREE_FRAME_HDR_SIZE, stdout);
        size_t w2 = (w1 == TRACETREE_FRAME_HDR_SIZE) ? fwrite(data, 1, data_sz, stdout) : 0;
        if (w1 < TRACETREE_FRAME_HDR_SIZE || w2 < data_sz || ferror(stdout) || fflush(stdout) != 0) {
            int saved = errno ? errno : EIO;
            int ret = (saved == EPIPE) ? -EPIPE : -EIO;
            fprintf(stderr, "[loader] Write error on stdout (framed-split): %s\n", strerror(saved));
            lctx->io_error = true;
            exiting = 1;
            return ret;
        }
    }

    return 0;
}

/*
 * Ring buffer sample callback:
 * Stream fixed-size binary V1 event records (framed by default, or raw with --raw)
 * to stdout. Python decodes them with monitor.ebpf_engine.decode_stream().
 */
static int handle_event(void *ctx, void *data, size_t data_sz)
{
    struct loader_ctx *lctx = (struct loader_ctx *)ctx;
    if (!lctx) {
        return -EINVAL;
    }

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

    return emit_event(lctx, data, data_sz);
}

static int flush_drop_stats(struct tracetree_bpf *skel, struct loader_ctx *lctx)
{
    int drop_fd = bpf_map__fd(skel->maps.drop_stats);
    if (drop_fd < 0)
        return 0;

    int nr_cpus = libbpf_num_possible_cpus();
    if (nr_cpus <= 0)
        return 0;

    struct loader_cpu_drop_state *states = calloc((size_t)nr_cpus, sizeof(*states));
    if (!states) {
        fprintf(stderr, "[loader] Failed to allocate per-CPU drop_stats buffer\n");
        return -ENOMEM;
    }

    int rc = 0;
    uint32_t zero = 0;
    if (bpf_map_lookup_elem(drop_fd, &zero, states) == 0) {
        for (int cpu = 0; cpu < nr_cpus; cpu++) {
            if (states[cpu].drop_count == 0)
                continue;

            struct tracetree_event_lost evt;
            memset(&evt, 0, sizeof(evt));
            evt.header.version = TRACETREE_EVENT_VERSION;
            evt.header.event_type = TRACETREE_EVENT_LOST;
            evt.header.size = (uint16_t)sizeof(evt);
            evt.header.cpu = (uint32_t)cpu;
            evt.header.ts_ns = states[cpu].window_end_ns
                                   ? states[cpu].window_end_ns
                                   : fallback_monotonic_ns();
            evt.header.cgroup_id = lctx->cgroup_id;
            memcpy(evt.header.comm, "tracetree-drop", sizeof("tracetree-drop"));

            evt.lost_count = states[cpu].drop_count;
            evt.window_start_ns = states[cpu].window_start_ns;
            evt.window_end_ns = states[cpu].window_end_ns;
            evt.reason_code = states[cpu].reason_code
                                  ? states[cpu].reason_code
                                  : TRACETREE_LOST_RESERVE_FAIL;

            rc = emit_event(lctx, &evt, sizeof(evt));
            if (rc < 0)
                break;
        }
    }

    free(states);
    return rc;
}

static void print_usage(const char *prog)
{
    fprintf(stderr, "Usage: %s [--cgroup-id <id>] [--raw] [<cgroup_id>]\n", prog);
    fprintf(stderr, "  --cgroup-id, -c: 64-bit integer representing target container cgroup v2\n");
    fprintf(stderr, "  --raw:           emit unframed raw V1 event records instead of framed packets\n");
}

int main(int argc, char **argv)
{
    const char *cgroup_str = NULL;
    bool raw_mode = false;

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
        } else if (strcmp(argv[i], "--raw") == 0) {
            raw_mode = true;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (argv[i][0] != '-') {
            /* Positional argument */
            cgroup_str = argv[i];
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }

    if (!cgroup_str) {
        print_usage(argv[0]);
        return 1;
    }

    if (cgroup_str[0] == '\0' || isspace((unsigned char)cgroup_str[0]) || cgroup_str[0] == '-') {
        fprintf(stderr, "Invalid cgroup_id '%s': must be a valid 64-bit unsigned integer\n", cgroup_str);
        return 1;
    }

    char *endptr = NULL;
    errno = 0;
    uint64_t cgroup_id = strtoull(cgroup_str, &endptr, 0);
    if (errno != 0 || endptr == cgroup_str || *endptr != '\0') {
        fprintf(stderr, "Invalid cgroup_id '%s': must be a valid 64-bit unsigned integer\n", cgroup_str);
        return 1;
    }

    crc32_init();
    libbpf_set_print(libbpf_print_fn);

    /* Ignore SIGPIPE so broken stdout pipes are handled via EPIPE instead of abrupt termination */
    signal(SIGPIPE, SIG_IGN);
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

    struct loader_ctx lctx = {
        .raw_mode = raw_mode,
        .io_error = false,
        .cgroup_id = cgroup_id,
    };

    struct ring_buffer *rb = ring_buffer__new(rb_fd, handle_event, &lctx, NULL);
    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        err = 1;
        goto cleanup_skel;
    }

    fprintf(stderr, "[loader] Attached and monitoring cgroup %llu. Streaming events to stdout...\n",
            (unsigned long long)cgroup_id);

    int exit_status = 0;
    while (!exiting) {
        err = ring_buffer__poll(rb, 100 /* timeout ms */);
        if (err == -EINTR) {
            continue;
        }
        if (err < 0) {
            fprintf(stderr, "Error polling ring buffer: %d (%s)\n", err, strerror(-err));
            exit_status = 1;
            break;
        }
    }
    if (lctx.io_error) {
        exit_status = 1;
    }

    fprintf(stderr, "[loader] Shutting down cleanly...\n");
    tracetree_bpf__detach(skel);

    if (!lctx.io_error) {
        int consume_err = ring_buffer__consume(rb);
        if (consume_err < 0 && consume_err != -EINTR) {
            fprintf(stderr, "[loader] Error draining ring buffer on shutdown: %d (%s)\n",
                    consume_err, strerror(-consume_err));
            exit_status = 1;
        }
    }

    if (!lctx.io_error) {
        if (flush_drop_stats(skel, &lctx) < 0) {
            exit_status = 1;
        }
    }

    ring_buffer__free(rb);
    tracetree_bpf__destroy(skel);
    return exit_status;

cleanup_skel:
    tracetree_bpf__destroy(skel);
    return err ? 1 : 0;
}
