/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 TraceTree Authors */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#define MAX_LOG_SIZE (256 * 1024)
static char log_buf[MAX_LOG_SIZE];

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
    (void)level;
    (void)format;
    (void)args;
    return 0; /* Suppress internal libbpf logging; we print formatted verifier summaries */
}

/*
 * Print the verifier instruction count line ("processed N insns ...") from log_buf.
 */
static void print_processed_line(const char *buf)
{
    const char *p = buf;
    while (*p) {
        const char *next = strchr(p, '\n');
        size_t len = next ? (size_t)(next - p) : strlen(p);
        if (strstr(p, "processed ") && strstr(p, "insns")) {
            printf("  %.*s\n", (int)len, p);
            return;
        }
        if (!next)
            break;
        p = next + 1;
    }
}

/*
 * Print the last N non-empty lines from the verifier log on failure.
 */
static void print_last_lines(const char *buf, int count)
{
    const char *lines[64];
    int line_lens[64];
    int total_lines = 0;

    const char *p = buf;
    while (*p && total_lines < 64) {
        const char *next = strchr(p, '\n');
        size_t len = next ? (size_t)(next - p) : strlen(p);
        if (len > 0) {
            lines[total_lines] = p;
            line_lens[total_lines] = (int)len;
            total_lines++;
        }
        if (!next)
            break;
        p = next + 1;
    }

    int start = (total_lines > count) ? (total_lines - count) : 0;
    printf("  --- Verifier Log (tail) ---\n");
    for (int i = start; i < total_lines; i++) {
        printf("  %.*s\n", line_lens[i], lines[i]);
    }
}

int main(int argc, char **argv)
{
    const char *obj_path = (argc > 1) ? argv[1] : "tracetree.bpf.o";

    libbpf_set_print(libbpf_print_fn);

    /* Phase 1: Discover all program names in the object */
    struct bpf_object *disc_obj = bpf_object__open_file(obj_path, NULL);
    if (!disc_obj) {
        fprintf(stderr, "Error: failed to open BPF object '%s': %d (%s)\n",
                obj_path, errno, strerror(errno));
        return 1;
    }

    char prog_names[32][64];
    int num_progs = 0;
    struct bpf_program *prog;
    bpf_object__for_each_program(prog, disc_obj) {
        const char *name = bpf_program__name(prog);
        if (name && num_progs < 32) {
            strncpy(prog_names[num_progs], name, sizeof(prog_names[0]) - 1);
            prog_names[num_progs][sizeof(prog_names[0]) - 1] = '\0';
            num_progs++;
        }
    }
    bpf_object__close(disc_obj);

    if (num_progs == 0) {
        fprintf(stderr, "Error: no programs found in '%s'\n", obj_path);
        return 1;
    }

    int fail_count = 0;

    /* Phase 2: For each program in turn, test load in isolation without attaching */
    for (int i = 0; i < num_progs; i++) {
        struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
        if (!obj) {
            fprintf(stderr, "Error: failed to re-open '%s' for program '%s'\n",
                    obj_path, prog_names[i]);
            fail_count++;
            continue;
        }

        bpf_object__for_each_program(prog, obj) {
            if (strcmp(bpf_program__name(prog), prog_names[i]) == 0) {
                bpf_program__set_autoload(prog, true);
                bpf_program__set_log_level(prog, 1);
                bpf_program__set_log_buf(prog, log_buf, sizeof(log_buf));
            } else {
                bpf_program__set_autoload(prog, false);
            }
        }

        memset(log_buf, 0, sizeof(log_buf));
        int err = bpf_object__load(obj);

        if (err == 0) {
            printf("[PASS] %s\n", prog_names[i]);
            print_processed_line(log_buf);
        } else {
            printf("[FAIL] %s (err=%d: %s)\n", prog_names[i], err, strerror(-err));
            print_processed_line(log_buf);
            print_last_lines(log_buf, 6);
            fail_count++;
        }

        bpf_object__close(obj);
    }

    return fail_count ? 1 : 0;
}
