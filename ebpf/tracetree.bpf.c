/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright (C) 2026 TraceTree Authors */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

/*
 * Prevent glibc / stdint header collision with vmlinux.h types
 * when compiling for eBPF target with Clang.
 */
#define _STDINT_H
#define _STDINT_H_
#define __CLANG_STDINT_H
#define _STDDEF_H
#define _STDDEF_H_
#define __STDDEF_H__
#define _LINUX_TYPES_H
#define _WCHAR_T

#include "events.h"

char LICENSE[] SEC("license") = "GPL";

/* ------------------------------------------------------------------------- */
/*  BPF MAP DEFINITIONS                                                      */
/* ------------------------------------------------------------------------- */

/*
 * Main event submission ring buffer (16MB).
 */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024);
} events SEC(".maps");

/*
 * Userspace-written container scope map keyed by full 64-bit cgroup v2 ID.
 * Key: __u64 cgroup_id, Value: __u8 (1 = active target).
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, __u8);
} cgroup_scope_map SEC(".maps");

/*
 * Unconditional per-CPU drop counter and time window for lost event accounting.
 */
struct cpu_drop_state {
    __u64 drop_count;
    __u64 window_start_ns;
    __u64 window_end_ns;
    __u32 reason_code;
    __u32 _pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct cpu_drop_state);
} drop_stats SEC(".maps");

/*
 * Scratch buffer for assembling argv in sys_enter_execve without stack overflow or
 * verifier path explosion. Sized >= 2 * TRACETREE_ARGV_MAX (1024 bytes).
 *
 * PREEMPTION RISK:
 * Per-CPU scratch buffers are shared across all probe executions on the same CPU.
 * If another probe (such as an NMI, a kprobe, or a nested tracepoint triggered
 * within the execution path) preempts this probe on the same CPU while argv_scratch_map
 * is in use, re-entrancy will cause concurrent access to this scratch buffer.
 * The preempting probe could overwrite or corrupt the scratch data of the preempted
 * probe, leading to corrupted argv strings in the generated event.
 */
struct argv_scratch {
    char data[1024];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct argv_scratch);
} argv_scratch_map SEC(".maps");

/*
 * Per-process metadata keyed by TGID, verified by start_time_ns (composite identity).
 */
struct process_info {
    __u64 start_time_ns;
    __u64 cgroup_id;
    __u32 tgid;
    __u32 ppid;
    __u32 uid;
    char  comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, struct process_info);
} proc_info_map SEC(".maps");

/*
 * Per-thread metadata keyed by TID.
 */
struct task_info {
    __u64 start_time_ns;
    __u32 tid;
    __u32 tgid;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);
    __type(value, struct task_info);
} task_info_map SEC(".maps");

/* ------------------------------------------------------------------------- */
/*  INTERNAL HELPERS                                                         */
/* ------------------------------------------------------------------------- */

/*
 * CO-RE flavor for older kernels (pre-5.5) where start_boottime was named real_start_time.
 */
struct task_struct___older {
    u64 real_start_time;
};

/*
 * Read task start time in nanoseconds across kernel versions via CO-RE.
 * Kernel 5.5+ renamed task_struct->real_start_time to start_boottime.
 */
static __always_inline __u64 get_task_start_time(struct task_struct *task)
{
    if (!task)
        return 0;
    if (bpf_core_field_exists(task->start_boottime)) {
        return BPF_CORE_READ(task, start_boottime);
    } else {
        struct task_struct___older *task_older = (void *)task;
        if (bpf_core_field_exists(task_older->real_start_time)) {
            return BPF_CORE_READ(task_older, real_start_time);
        }
    }
    if (bpf_core_field_exists(task->start_time)) {
        return BPF_CORE_READ(task, start_time);
    }
    return 0;
}

/*
 * Read start time of current process from group leader task.
 */
static __always_inline __u64 get_current_process_start_time(void)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task)
        return bpf_ktime_get_ns();
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    __u64 st = get_task_start_time(leader ? leader : task);
    if (!st)
        st = bpf_ktime_get_ns();
    return st;
}

/*
 * Check container scope: compare current cgroup ID and ancestor cgroup IDs
 * against userspace-configured 64-bit scope map. Return early if out of scope.
 */
static __always_inline bool is_in_scope(void)
{
    __u64 cg_id = bpf_get_current_cgroup_id();
    __u8 *val = bpf_map_lookup_elem(&cgroup_scope_map, &cg_id);
    if (val)
        return true;

    /* Check ancestor cgroups up the tree */
    #pragma unroll
    for (int level = 0; level < 8; level++) {
        __u64 anc_id = bpf_get_current_ancestor_cgroup_id(level);
        if (!anc_id)
            break;
        if (anc_id == cg_id)
            continue;
        val = bpf_map_lookup_elem(&cgroup_scope_map, &anc_id);
        if (val)
            return true;
    }

    return false;
}

/*
 * Record buffer loss on reserve failure.
 */
static __always_inline void record_loss(__u32 reason)
{
    __u32 zero = 0;
    struct cpu_drop_state *state = bpf_map_lookup_elem(&drop_stats, &zero);
    if (!state)
        return;
    __u64 now = bpf_ktime_get_ns();
    if (state->drop_count == 0) {
        state->window_start_ns = now;
        state->reason_code = reason;
    }
    state->window_end_ns = now;
    state->drop_count++;
}

/*
 * Initialize common 80-byte header.
 */
static __always_inline void fill_header(struct tracetree_event_header *hdr,
                                       __u16 event_type,
                                       __u16 size,
                                       __u64 start_time_ns)
{
    hdr->version = TRACETREE_EVENT_VERSION;
    hdr->event_type = event_type;
    hdr->size = size;
    hdr->flags = 0;
    hdr->cpu = bpf_get_smp_processor_id();
    hdr->ts_ns = bpf_ktime_get_ns();
    hdr->start_time_ns = start_time_ns;
    hdr->cgroup_id = bpf_get_current_cgroup_id();
    hdr->scope_id = 0; /* reserved and unused; no enforcement capability */

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    hdr->tgid = (__u32)(pid_tgid >> 32);
    hdr->tid = (__u32)pid_tgid;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (task) {
        struct task_struct *parent = BPF_CORE_READ(task, real_parent);
        hdr->ppid = parent ? BPF_CORE_READ(parent, tgid) : 0;
    } else {
        hdr->ppid = 0;
    }

    hdr->uid = (__u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(hdr->comm, sizeof(hdr->comm));
}

/*
 * Emit LOST event if previous drops occurred on this CPU.
 */
static __always_inline void flush_pending_drops(__u64 start_time_ns)
{
    __u32 zero = 0;
    struct cpu_drop_state *state = bpf_map_lookup_elem(&drop_stats, &zero);
    if (!state || state->drop_count == 0)
        return;

    struct tracetree_event_lost *lost = bpf_ringbuf_reserve(&events, sizeof(*lost), 0);
    if (!lost) {
        state->window_end_ns = bpf_ktime_get_ns();
        return;
    }

    __builtin_memset(lost, 0, sizeof(*lost));
    fill_header(&lost->header, TRACETREE_EVENT_LOST, sizeof(*lost), start_time_ns);
    lost->lost_count = state->drop_count;
    lost->window_start_ns = state->window_start_ns;
    lost->window_end_ns = state->window_end_ns;
    lost->reason_code = state->reason_code ? state->reason_code : TRACETREE_LOST_RESERVE_FAIL;

    bpf_ringbuf_submit(lost, 0);

    state->drop_count = 0;
    state->window_start_ns = 0;
    state->window_end_ns = 0;
    state->reason_code = 0;
}

/*
 * Maintain composite process identity (tgid, start_time_ns) in proc_info_map.
 */
static __always_inline void update_process_identity(__u32 tgid, __u32 tid, __u64 start_time_ns)
{
    struct process_info *pinfo = bpf_map_lookup_elem(&proc_info_map, &tgid);
    if (!pinfo || pinfo->start_time_ns != start_time_ns) {
        struct process_info new_info;
        __builtin_memset(&new_info, 0, sizeof(new_info));
        new_info.tgid = tgid;
        new_info.start_time_ns = start_time_ns;
        new_info.cgroup_id = bpf_get_current_cgroup_id();
        new_info.uid = (__u32)bpf_get_current_uid_gid();
        bpf_get_current_comm(new_info.comm, sizeof(new_info.comm));
        struct task_struct *task = (struct task_struct *)bpf_get_current_task();
        if (task) {
            struct task_struct *parent = BPF_CORE_READ(task, real_parent);
            new_info.ppid = parent ? BPF_CORE_READ(parent, tgid) : 0;
        }
        bpf_map_update_elem(&proc_info_map, &tgid, &new_info, BPF_ANY);
    }

    struct task_info tinfo;
    __builtin_memset(&tinfo, 0, sizeof(tinfo));
    tinfo.tid = tid;
    tinfo.tgid = tgid;
    tinfo.start_time_ns = start_time_ns;
    bpf_map_update_elem(&task_info_map, &tid, &tinfo, BPF_ANY);
}

/* ------------------------------------------------------------------------- */
/*  TRACEPOINTS                                                              */
/* ------------------------------------------------------------------------- */

/*
 * sys_enter_execve
 */
SEC("tracepoint/syscalls/sys_enter_execve")
int tracepoint_sys_enter_execve(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_in_scope())
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);
    __u32 tid = (__u32)pid_tgid;
    __u64 start_time_ns = get_current_process_start_time();

    update_process_identity(tgid, tid, start_time_ns);
    flush_pending_drops(start_time_ns);

    struct tracetree_event_exec *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt) {
        record_loss(TRACETREE_LOST_RESERVE_FAIL);
        return 0;
    }

    __builtin_memset(evt, 0, sizeof(*evt));
    fill_header(&evt->header, TRACETREE_EVENT_EXEC, sizeof(*evt), start_time_ns);
    evt->retval = 0;

    /* Read executable path */
    const char *fn_ptr = (const char *)ctx->args[0];
    if (fn_ptr) {
        long res = bpf_probe_read_user_str(evt->filename, sizeof(evt->filename), fn_ptr);
        if (res > 0) {
            if (res >= sizeof(evt->filename)) {
                evt->header.flags |= TRACETREE_FLAG_TRUNCATED;
                evt->filename_len = sizeof(evt->filename) - 1;
                evt->filename[sizeof(evt->filename) - 1] = '\0';
            } else {
                evt->filename_len = (__u16)(res - 1);
            }
        }
    }

    /* Read arguments boundedly using per-CPU scratch map */
    const char *const *argv_ptr = (const char *const *)ctx->args[1];
    if (argv_ptr) {
        const __u32 zero = 0;
        struct argv_scratch *scratch = bpf_map_lookup_elem(&argv_scratch_map, &zero);
        if (scratch) {
            __builtin_memset(scratch->data, 0, TRACETREE_ARGV_MAX);
            __u32 cur_len = 0;
            int num_read = 0;

            #pragma unroll
            for (int i = 0; i < 8; i++) {
                const char *arg = NULL;
                if (bpf_probe_read_user(&arg, sizeof(arg), &argv_ptr[i]) < 0 || !arg)
                    break;

                /*
                 * Arguments are space-joined.
                 * Note: arguments that themselves contain spaces are ambiguous when reconstructed.
                 */
                if (cur_len > 0) {
                    if (cur_len >= TRACETREE_ARGV_MAX - 1) {
                        evt->header.flags |= TRACETREE_FLAG_TRUNCATED;
                        break;
                    }
                    asm volatile("" : "+r"(cur_len));
                    __u32 space_idx = cur_len & (TRACETREE_ARGV_MAX - 1);
                    scratch->data[space_idx] = ' ';
                    cur_len++;
                }

                /*
                 * Read argument directly into scratch + masked offset with ONE constant-size read.
                 * The index mask (& (TRACETREE_ARGV_MAX - 1)) bounds the offset to [0, 511].
                 * Reading a constant size TRACETREE_ARGV_MAX (512) guarantees maximum access offset
                 * is 511 + 512 = 1023 < 1024 (scratch buffer size), proving safety to the verifier.
                 */
                asm volatile("" : "+r"(cur_len));
                __u32 read_off = cur_len & (TRACETREE_ARGV_MAX - 1);
                long n = bpf_probe_read_user_str(&scratch->data[read_off],
                                                 TRACETREE_ARGV_MAX,
                                                 arg);
                if (n <= 0)
                    break;

                if (n >= TRACETREE_ARGV_MAX)
                    evt->header.flags |= TRACETREE_FLAG_TRUNCATED;

                /* Advance cur_len by n - 1 using a clamped scalar */
                __u32 arg_len = (__u32)(n - 1);
                if (arg_len > TRACETREE_ARGV_MAX - 1)
                    arg_len = TRACETREE_ARGV_MAX - 1;

                cur_len += arg_len;
                if (cur_len >= TRACETREE_ARGV_MAX - 1) {
                    evt->header.flags |= TRACETREE_FLAG_TRUNCATED;
                    cur_len = TRACETREE_ARGV_MAX - 1;
                    num_read++;
                    break;
                }

                cur_len &= (TRACETREE_ARGV_MAX - 1);
                asm volatile("" : "+r"(cur_len));
                num_read++;
            }

            /* Check if a 9th argument exists beyond the 8 captured */
            if (num_read == 8) {
                const char *arg8 = NULL;
                if (bpf_probe_read_user(&arg8, sizeof(arg8), &argv_ptr[8]) == 0 && arg8) {
                    evt->header.flags |= TRACETREE_FLAG_TRUNCATED;
                }
            }

            /* Ensure NUL termination in scratch buffer */
            scratch->data[TRACETREE_ARGV_MAX - 1] = '\0';

            /* Copy assembled argv from scratch to ringbuf event with ONE constant-size memcpy */
            __builtin_memcpy(evt->argv, scratch->data, TRACETREE_ARGV_MAX);
            evt->argv[TRACETREE_ARGV_MAX - 1] = '\0';
            evt->argv_len = (__u16)cur_len;
        }
    }

    bpf_ringbuf_submit(evt, 0);
    return 0;
}

/*
 * sys_enter_openat
 */
SEC("tracepoint/syscalls/sys_enter_openat")
int tracepoint_sys_enter_openat(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_in_scope())
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);
    __u32 tid = (__u32)pid_tgid;
    __u64 start_time_ns = get_current_process_start_time();

    update_process_identity(tgid, tid, start_time_ns);
    flush_pending_drops(start_time_ns);

    struct tracetree_event_openat *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt) {
        record_loss(TRACETREE_LOST_RESERVE_FAIL);
        return 0;
    }

    __builtin_memset(evt, 0, sizeof(*evt));
    fill_header(&evt->header, TRACETREE_EVENT_OPENAT, sizeof(*evt), start_time_ns);

    evt->dfd = (__s32)ctx->args[0];
    evt->flags = (__u32)ctx->args[2];
    evt->mode = (__u32)ctx->args[3];
    evt->retval = 0;

    const char *path_ptr = (const char *)ctx->args[1];
    if (path_ptr) {
        long res = bpf_probe_read_user_str(evt->path, sizeof(evt->path), path_ptr);
        if (res > 0) {
            if (res >= sizeof(evt->path)) {
                evt->header.flags |= TRACETREE_FLAG_TRUNCATED;
                evt->path_len = sizeof(evt->path) - 1;
                evt->path[sizeof(evt->path) - 1] = '\0';
            } else {
                evt->path_len = (__u16)(res - 1);
            }
        }
    }

    bpf_ringbuf_submit(evt, 0);
    return 0;
}

/*
 * sys_enter_connect
 *
 * NOTE: Reading sockaddr from user memory at sys_enter_connect is inherently racy (TOCTOU).
 * Userspace memory could be modified concurrently between sys_enter and the kernel copy.
 * This probe is for observation only and does not prevent tampering.
 */
SEC("tracepoint/syscalls/sys_enter_connect")
int tracepoint_sys_enter_connect(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_in_scope())
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);
    __u32 tid = (__u32)pid_tgid;
    __u64 start_time_ns = get_current_process_start_time();

    update_process_identity(tgid, tid, start_time_ns);
    flush_pending_drops(start_time_ns);

    struct tracetree_event_connect *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt) {
        record_loss(TRACETREE_LOST_RESERVE_FAIL);
        return 0;
    }

    __builtin_memset(evt, 0, sizeof(*evt));
    fill_header(&evt->header, TRACETREE_EVENT_CONNECT, sizeof(*evt), start_time_ns);

    evt->sockfd = (__s32)ctx->args[0];
    const void *uaddr = (const void *)ctx->args[1];
    int addrlen = (int)ctx->args[2];
    evt->retval = 0;
    evt->addr_class = TRACETREE_ADDR_OTHER;

    if (!uaddr || addrlen < 2) {
        bpf_ringbuf_submit(evt, 0);
        return 0;
    }

    __u16 family = 0;
    if (bpf_probe_read_user(&family, sizeof(family), uaddr) < 0) {
        bpf_ringbuf_submit(evt, 0);
        return 0;
    }
    evt->family = family;

    if (family == 2) { /* AF_INET */
        struct {
            __u16 sin_family;
            __u16 sin_port;
            __u32 sin_addr;
        } sin4;
        __builtin_memset(&sin4, 0, sizeof(sin4));
        if (bpf_probe_read_user(&sin4, sizeof(sin4), uaddr) == 0) {
            evt->port = bpf_ntohs(sin4.sin_port);
            __builtin_memcpy(evt->addr, &sin4.sin_addr, 4);

            __u8 b0 = evt->addr[0];
            __u8 b1 = evt->addr[1];

            /* Loopback: 127.0.0.0/8 */
            if (b0 == 127) {
                evt->addr_class = TRACETREE_ADDR_LOOPBACK;
            }
            /* Private: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 */
            else if (b0 == 10 ||
                     (b0 == 172 && (b1 & 0xf0) == 16) ||
                     (b0 == 192 && b1 == 168) ||
                     (b0 == 169 && b1 == 254)) {
                evt->addr_class = TRACETREE_ADDR_PRIVATE;
            }
            /* Other: 0.0.0.0/8, multicast (224-239), broadcast/reserved (>=240) */
            else if (b0 == 0 || b0 >= 224) {
                evt->addr_class = TRACETREE_ADDR_OTHER;
            }
            /* Public globally routable */
            else {
                evt->addr_class = TRACETREE_ADDR_PUBLIC;
            }
        }
    } else if (family == 10) { /* AF_INET6 */
        struct {
            __u16 sin6_family;
            __u16 sin6_port;
            __u32 sin6_flowinfo;
            __u8  sin6_addr[16];
            __u32 sin6_scope_id;
        } sin6;
        __builtin_memset(&sin6, 0, sizeof(sin6));
        if (bpf_probe_read_user(&sin6, sizeof(sin6), uaddr) == 0) {
            evt->port = bpf_ntohs(sin6.sin6_port);
            __builtin_memcpy(evt->addr, sin6.sin6_addr, 16);

            /* Check for IPv4-mapped IPv6: ::ffff:x.x.x.x */
            bool is_mapped = (evt->addr[0] == 0 && evt->addr[1] == 0 &&
                              evt->addr[2] == 0 && evt->addr[3] == 0 &&
                              evt->addr[4] == 0 && evt->addr[5] == 0 &&
                              evt->addr[6] == 0 && evt->addr[7] == 0 &&
                              evt->addr[8] == 0 && evt->addr[9] == 0 &&
                              evt->addr[10] == 0xff && evt->addr[11] == 0xff);

            if (is_mapped) {
                __u8 mb0 = evt->addr[12];
                __u8 mb1 = evt->addr[13];
                if (mb0 == 127) {
                    evt->addr_class = TRACETREE_ADDR_LOOPBACK;
                } else if (mb0 == 10 ||
                           (mb0 == 172 && (mb1 & 0xf0) == 16) ||
                           (mb0 == 192 && mb1 == 168) ||
                           (mb0 == 169 && mb1 == 254)) {
                    evt->addr_class = TRACETREE_ADDR_PRIVATE;
                } else if (mb0 == 0 || mb0 >= 224) {
                    evt->addr_class = TRACETREE_ADDR_OTHER;
                } else {
                    evt->addr_class = TRACETREE_ADDR_PUBLIC;
                }
            } else {
                /* Pure IPv6 loopback: ::1 */
                bool is_loopback = (evt->addr[0] == 0 && evt->addr[1] == 0 &&
                                    evt->addr[2] == 0 && evt->addr[3] == 0 &&
                                    evt->addr[4] == 0 && evt->addr[5] == 0 &&
                                    evt->addr[6] == 0 && evt->addr[7] == 0 &&
                                    evt->addr[8] == 0 && evt->addr[9] == 0 &&
                                    evt->addr[10] == 0 && evt->addr[11] == 0 &&
                                    evt->addr[12] == 0 && evt->addr[13] == 0 &&
                                    evt->addr[14] == 0 && evt->addr[15] == 1);
                /* Unspecified: :: */
                bool is_unspec = (evt->addr[0] == 0 && evt->addr[1] == 0 &&
                                  evt->addr[2] == 0 && evt->addr[3] == 0 &&
                                  evt->addr[4] == 0 && evt->addr[5] == 0 &&
                                  evt->addr[6] == 0 && evt->addr[7] == 0 &&
                                  evt->addr[8] == 0 && evt->addr[9] == 0 &&
                                  evt->addr[10] == 0 && evt->addr[11] == 0 &&
                                  evt->addr[12] == 0 && evt->addr[13] == 0 &&
                                  evt->addr[14] == 0 && evt->addr[15] == 0);

                if (is_loopback) {
                    evt->addr_class = TRACETREE_ADDR_LOOPBACK;
                } else if ((evt->addr[0] & 0xfe) == 0xfc || /* ULA fc00::/7 */
                           (evt->addr[0] == 0xfe && (evt->addr[1] & 0xc0) == 0x80)) { /* fe80::/10 */
                    evt->addr_class = TRACETREE_ADDR_PRIVATE;
                } else if (is_unspec || evt->addr[0] == 0xff) { /* Multicast ff00::/8 */
                    evt->addr_class = TRACETREE_ADDR_OTHER;
                } else {
                    evt->addr_class = TRACETREE_ADDR_PUBLIC;
                }
            }
        }
    } else if (family == 1) { /* AF_UNIX */
        evt->addr_class = TRACETREE_ADDR_UNIX;
        const char *sun_path_ptr = ((const char *)uaddr) + 2; /* offset of sun_path */
        long r = bpf_probe_read_user_str(evt->unix_path, sizeof(evt->unix_path), sun_path_ptr);
        if (r > 0) {
            evt->unix_path_len = (__u16)(r - 1);
        } else {
            /* Abstract socket or empty path */
            evt->unix_path_len = 0;
        }
    } else {
        evt->addr_class = TRACETREE_ADDR_OTHER;
    }

    bpf_ringbuf_submit(evt, 0);
    return 0;
}

/*
 * sys_enter_ptrace
 */
SEC("tracepoint/syscalls/sys_enter_ptrace")
int tracepoint_sys_enter_ptrace(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_in_scope())
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);
    __u32 tid = (__u32)pid_tgid;
    __u64 start_time_ns = get_current_process_start_time();

    update_process_identity(tgid, tid, start_time_ns);
    flush_pending_drops(start_time_ns);

    struct tracetree_event_ptrace *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt) {
        record_loss(TRACETREE_LOST_RESERVE_FAIL);
        return 0;
    }

    __builtin_memset(evt, 0, sizeof(*evt));
    fill_header(&evt->header, TRACETREE_EVENT_PTRACE, sizeof(*evt), start_time_ns);

    evt->request = (__s64)ctx->args[0];
    evt->target_pid = (__s64)ctx->args[1];
    evt->addr = (__u64)ctx->args[2];
    evt->data = (__u64)ctx->args[3];
    evt->retval = 0;

    bpf_ringbuf_submit(evt, 0);
    return 0;
}

/*
 * sched_process_fork
 */
SEC("raw_tracepoint/sched_process_fork")
int raw_tracepoint_sched_process_fork(struct bpf_raw_tracepoint_args *ctx)
{
    if (!is_in_scope())
        return 0;

    struct task_struct *parent = (struct task_struct *)ctx->args[0];
    struct task_struct *child = (struct task_struct *)ctx->args[1];
    if (!parent || !child) {
        record_loss(TRACETREE_LOST_RESERVE_FAIL);
        return 0;
    }

    __u32 parent_tgid = BPF_CORE_READ(parent, tgid);
    __u32 child_tgid = BPF_CORE_READ(child, tgid);
    __u32 child_tid = BPF_CORE_READ(child, pid);

    __u64 parent_st = get_task_start_time(parent);
    if (!parent_st)
        parent_st = get_current_process_start_time();

    __u64 child_st = get_task_start_time(child);
    if (!child_st)
        child_st = bpf_ktime_get_ns();

    /* Process identity: copy parent process state to child if new thread group */
    if (child_tgid == child_tid) {
        struct process_info *parent_proc = bpf_map_lookup_elem(&proc_info_map, &parent_tgid);
        struct process_info child_proc;
        __builtin_memset(&child_proc, 0, sizeof(child_proc));

        if (parent_proc && parent_proc->start_time_ns == parent_st) {
            child_proc = *parent_proc;
        } else {
            child_proc.cgroup_id = bpf_get_current_cgroup_id();
            child_proc.uid = (__u32)bpf_get_current_uid_gid();
            bpf_get_current_comm(child_proc.comm, sizeof(child_proc.comm));
        }

        child_proc.tgid = child_tgid;
        child_proc.ppid = parent_tgid;
        child_proc.start_time_ns = child_st;
        bpf_map_update_elem(&proc_info_map, &child_tgid, &child_proc, BPF_ANY);
    }

    /* Update thread state */
    struct task_info tinfo;
    __builtin_memset(&tinfo, 0, sizeof(tinfo));
    tinfo.tid = child_tid;
    tinfo.tgid = child_tgid;
    tinfo.start_time_ns = child_st;
    bpf_map_update_elem(&task_info_map, &child_tid, &tinfo, BPF_ANY);

    flush_pending_drops(parent_st);

    struct tracetree_event_fork *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt) {
        record_loss(TRACETREE_LOST_RESERVE_FAIL);
        return 0;
    }

    __builtin_memset(evt, 0, sizeof(*evt));
    fill_header(&evt->header, TRACETREE_EVENT_FORK, sizeof(*evt), parent_st);

    evt->child_tgid = child_tgid;
    evt->child_tid = child_tid;
    evt->child_start_time_ns = child_st;
    evt->clone_flags = (__u64)BPF_CORE_READ(child, flags);

    bpf_ringbuf_submit(evt, 0);
    return 0;
}

/*
 * sched_process_exit
 */
SEC("raw_tracepoint/sched_process_exit")
int raw_tracepoint_sched_process_exit(struct bpf_raw_tracepoint_args *ctx)
{
    if (!is_in_scope())
        return 0;

    struct task_struct *task = (struct task_struct *)ctx->args[0];
    if (!task) {
        record_loss(TRACETREE_LOST_RESERVE_FAIL);
        return 0;
    }

    __u32 tid = BPF_CORE_READ(task, pid);
    __u32 tgid = BPF_CORE_READ(task, tgid);

    /* Stage 1: Evict thread state immediately */
    bpf_map_delete_elem(&task_info_map, &tid);

    /*
     * Do NOT delete proc_info_map[tgid] here!
     * Sibling threads or pending audit events may still be in-flight.
     * Full process state is evicted only in sched_process_free when pid == tgid.
     */

    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    __u64 start_time_ns = get_task_start_time(leader ? leader : task);
    if (!start_time_ns)
        start_time_ns = get_current_process_start_time();

    flush_pending_drops(start_time_ns);

    struct tracetree_event_exit *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt) {
        record_loss(TRACETREE_LOST_RESERVE_FAIL);
        return 0;
    }

    __builtin_memset(evt, 0, sizeof(*evt));
    fill_header(&evt->header, TRACETREE_EVENT_EXIT, sizeof(*evt), start_time_ns);

    int exit_code = BPF_CORE_READ(task, exit_code);
    evt->exit_code = exit_code >> 8;
    evt->signal = (__u32)(exit_code & 0x7f);

    /* Group exit flag */
    bool group_dead = (bool)ctx->args[1];
    evt->is_group_exit = group_dead ? 1 : (tid == tgid ? 1 : 0);

    bpf_ringbuf_submit(evt, 0);
    return 0;
}

/*
 * sched_process_free
 * Stage 2 Process Eviction: evict proc_info_map entry only when the whole
 * process's thread group leader task_struct memory is being freed.
 */
SEC("raw_tracepoint/sched_process_free")
int raw_tracepoint_sched_process_free(struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *task = (struct task_struct *)ctx->args[0];
    if (!task)
        return 0;

    __u32 pid = BPF_CORE_READ(task, pid);
    __u32 tgid = BPF_CORE_READ(task, tgid);

    if (pid == tgid) {
        bpf_map_delete_elem(&proc_info_map, &tgid);
    }

    return 0;
}
