/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 TraceTree Authors */
#ifndef __TRACETREE_EBPF_EVENTS_H__
#define __TRACETREE_EBPF_EVENTS_H__

/*
 * TraceTree eBPF Event Contract (Version 1)
 *
 * SAFETY RULES & MEMORY HYGIENE:
 * 1. Fixed-size, zero-implicit-padding structures. All alignment padding is explicit.
 * 2. PRODUCER MUST ZERO-INITIALIZE every struct before writing fields (including padding).
 * 3. Never allocate event structs on the eBPF stack (512-byte limit). Use either:
 *    - bpf_ringbuf_reserve(&events, sizeof(*event), 0)
 *    - Per-CPU scratch array map (bpf_map_lookup_elem(&scratch, &zero))
 * 4. Process identity is strictly composite: (tgid, start_time_ns). Never PID alone.
 */

#if defined(__linux__) && defined(__KERNEL__)
#include <linux/types.h>
#elif defined(__linux__)
#include <linux/types.h>
#include <stddef.h>
#else
#include <stdint.h>
#include <stddef.h>
typedef uint8_t   __u8;
typedef uint16_t  __u16;
typedef uint32_t  __u32;
typedef uint64_t  __u64;
typedef int8_t    __s8;
typedef int16_t   __s16;
typedef int32_t   __s32;
typedef int64_t   __s64;
#endif

#define TRACETREE_EVENT_VERSION 1

/* Event Types */
#define TRACETREE_EVENT_EXEC    1
#define TRACETREE_EVENT_OPENAT  2
#define TRACETREE_EVENT_CONNECT 3
#define TRACETREE_EVENT_PTRACE  4
#define TRACETREE_EVENT_EXIT    5
#define TRACETREE_EVENT_FORK    6
#define TRACETREE_EVENT_LOST    7

/* Header Flags */
#define TRACETREE_FLAG_TRUNCATED (1 << 0) /* Variable-length data was truncated */

/*
 * Network Address Classes (kernel-computed classification)
 *
 * TRACETREE_ADDR_LOOPBACK (1):
 *   - IPv4 loopback: 127.0.0.0/8 (entire subnet, e.g. 127.0.0.1, 127.0.0.53)
 *   - IPv6 loopback: ::1/128
 *   - IPv4-mapped IPv6 loopback: ::ffff:127.0.0.0/104 (e.g. ::ffff:127.0.0.1)
 *
 * TRACETREE_ADDR_PRIVATE (2):
 *   - IPv4 RFC 1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
 *   - IPv4 Link-Local / Cloud metadata: 169.254.0.0/16
 *   - IPv6 Unique Local Address (ULA): fc00::/7
 *   - IPv6 Link-Local: fe80::/10
 *   - IPv4-mapped IPv6 equivalents of above (e.g. ::ffff:10.0.0.0/104, ::ffff:169.254.0.0/112)
 *
 * TRACETREE_ADDR_PUBLIC (3):
 *   - Globally routable unicast IPv4 and IPv6 addresses
 *   - IPv4-mapped IPv6 public addresses (::ffff:x.x.x.x where x.x.x.x is public)
 *
 * TRACETREE_ADDR_UNIX (4):
 *   - AF_UNIX local filesystem or abstract domain sockets
 *
 * TRACETREE_ADDR_OTHER (5):
 *   - Multicast (224.0.0.0/4, ff00::/8), broadcast (255.255.255.255),
 *     unspecified (0.0.0.0, ::), netlink, packet, or unrecognized family
 */
#define TRACETREE_ADDR_LOOPBACK 1
#define TRACETREE_ADDR_PRIVATE  2
#define TRACETREE_ADDR_PUBLIC   3
#define TRACETREE_ADDR_UNIX     4
#define TRACETREE_ADDR_OTHER    5

/* Lost Reason Codes */
#define TRACETREE_LOST_RESERVE_FAIL 1 /* Ringbuf reserve failed (-ENOBUFS / full) */
#define TRACETREE_LOST_MEM_LIMIT    2 /* Memory cgroup or allocation limit exceeded */
#define TRACETREE_LOST_FILTER_DROP  3 /* Dropped due to internal queue backpressure */

#define TRACETREE_PATH_MAX 256
#define TRACETREE_ARGV_MAX 512
#define TRACETREE_UNIX_PATH_MAX 108

/*
 * Common Event Header (80 bytes)
 * Precedes every event emitted to the ring buffer.
 */
struct tracetree_event_header {
    __u32 version;         /* Contract version (TRACETREE_EVENT_VERSION = 1) */
    __u16 event_type;      /* TRACETREE_EVENT_* */
    __u16 size;            /* Total event size in bytes including header */
    __u32 flags;           /* Bitmask of TRACETREE_FLAG_* */
    __u32 cpu;             /* CPU processor core index */
    __u64 ts_ns;           /* Monotonic timestamp (bpf_ktime_get_ns()) */
    __u64 start_time_ns;   /* Process start timestamp (monotonic) */
    __u64 cgroup_id;       /* Full 64-bit kernel cgroup v2 ID */
    __u64 scope_id;        /* Reserved and unused (default 0); no enforcement capability */
    __u32 tgid;            /* Thread Group ID (Process ID in userspace) */
    __u32 tid;             /* Thread ID */
    __u32 ppid;            /* Parent Process ID */
    __u32 uid;             /* User ID of task */
    char  comm[16];        /* Process executable name (truncated to 15 + NUL) */
};

/*
 * EXEC Event (856 bytes)
 * Emitted on sched_process_exec or bprm_check_security.
 */
struct tracetree_event_exec {
    struct tracetree_event_header header;
    __s32 retval;                     /* Execve return value / status */
    __u16 filename_len;               /* Length of filename in bytes */
    __u16 argv_len;                   /* Length of captured arguments */
    char  filename[TRACETREE_PATH_MAX]; /* Resolved executable path */
    char  argv[TRACETREE_ARGV_MAX];     /* Concatenated arguments */
};

/*
 * OPENAT Event (360 bytes)
 * Emitted on sys_enter_openat / file_open.
 */
struct tracetree_event_openat {
    struct tracetree_event_header header;
    __s32 dfd;                        /* Directory file descriptor (e.g. AT_FDCWD) */
    __u32 flags;                      /* Open flags (O_RDONLY, O_WRONLY, O_CREAT...) */
    __u32 mode;                       /* Permission mode for creation */
    __s32 retval;                     /* Openat return descriptor or -errno */
    __u16 path_len;                   /* Length of path */
    __u16 _pad;                       /* Explicit alignment padding */
    char  path[TRACETREE_PATH_MAX];   /* Target file path */
    __u8  _pad2[4];                   /* Explicit alignment to 8-byte boundary */
};

/*
 * CONNECT Event (232 bytes)
 * Emitted on sys_enter_connect / socket_connect.
 */
struct tracetree_event_connect {
    struct tracetree_event_header header;
    __s32 sockfd;                     /* Socket file descriptor */
    __s32 retval;                     /* Connect return code (0 or -errno) */
    __u16 family;                     /* AF_INET, AF_INET6, AF_UNIX */
    __u16 port;                       /* Destination port (host byte order) */
    __u8  addr_class;                 /* Kernel-computed TRACETREE_ADDR_* */
    __u8  _pad[3];                    /* Explicit alignment padding */
    __u8  addr[16];                   /* IPv4 (first 4 bytes) or IPv6 (16 bytes) */
    __u16 unix_path_len;              /* Length of unix domain socket path */
    __u8  _pad2[6];                   /* Explicit alignment padding */
    char  unix_path[TRACETREE_UNIX_PATH_MAX]; /* AF_UNIX path */
    __u8  _pad3[4];                   /* Explicit alignment to 8-byte boundary */
};

/*
 * FORK / CLONE Event (104 bytes)
 * Emitted on sched_process_fork. Required for process tree assembly.
 */
struct tracetree_event_fork {
    struct tracetree_event_header header;
    __u32 child_tgid;                 /* Child Process ID */
    __u32 child_tid;                  /* Child Thread ID */
    __u64 child_start_time_ns;        /* Monotonic start time of child */
    __u64 clone_flags;                /* Flags passed to clone/clone3 */
};

/*
 * PTRACE Event (120 bytes)
 * Emitted on sys_enter_ptrace. High-severity anti-analysis indicator.
 */
struct tracetree_event_ptrace {
    struct tracetree_event_header header;
    __s64 request;                    /* PTRACE_TRACEME, PTRACE_ATTACH... */
    __s64 target_pid;                 /* Target PID being traced */
    __u64 addr;                       /* Address argument */
    __u64 data;                       /* Data argument */
    __s64 retval;                     /* Syscall return code */
};

/*
 * EXIT Event (96 bytes)
 * Emitted on sched_process_exit.
 */
struct tracetree_event_exit {
    struct tracetree_event_header header;
    __s32 exit_code;                  /* Exit status / return code */
    __u32 signal;                     /* Terminating signal if signaled */
    __u8  is_group_exit;              /* 1 if entire thread group is terminating */
    __u8  _pad[7];                    /* Explicit alignment to 8-byte boundary */
};

/*
 * LOST Event (112 bytes)
 * First-class loss telemetry emitted when buffer backpressure occurs.
 */
struct tracetree_event_lost {
    struct tracetree_event_header header;
    __u64 lost_count;                 /* Number of dropped events in this window */
    __u64 window_start_ns;            /* Start timestamp of drop window */
    __u64 window_end_ns;              /* End timestamp of drop window */
    __u32 reason_code;                /* TRACETREE_LOST_* */
    __u32 _pad;                       /* Explicit alignment padding */
};

/*
 * Compile-time Static Assertions
 * Guarantee zero padding variance and strict byte layout match.
 */
_Static_assert(sizeof(struct tracetree_event_header) == 80, "tracetree_event_header size mismatch");
_Static_assert(sizeof(struct tracetree_event_exec) == 856, "tracetree_event_exec size mismatch");
_Static_assert(sizeof(struct tracetree_event_openat) == 360, "tracetree_event_openat size mismatch");
_Static_assert(sizeof(struct tracetree_event_connect) == 232, "tracetree_event_connect size mismatch");
_Static_assert(sizeof(struct tracetree_event_fork) == 104, "tracetree_event_fork size mismatch");
_Static_assert(sizeof(struct tracetree_event_ptrace) == 120, "tracetree_event_ptrace size mismatch");
_Static_assert(sizeof(struct tracetree_event_exit) == 96, "tracetree_event_exit size mismatch");
_Static_assert(sizeof(struct tracetree_event_lost) == 112, "tracetree_event_lost size mismatch");

_Static_assert(offsetof(struct tracetree_event_header, version) == 0, "offset mismatch");
_Static_assert(offsetof(struct tracetree_event_header, event_type) == 4, "offset mismatch");
_Static_assert(offsetof(struct tracetree_event_header, size) == 6, "offset mismatch");
_Static_assert(offsetof(struct tracetree_event_header, flags) == 8, "offset mismatch");
_Static_assert(offsetof(struct tracetree_event_header, cpu) == 12, "offset mismatch");
_Static_assert(offsetof(struct tracetree_event_header, ts_ns) == 16, "offset mismatch");
_Static_assert(offsetof(struct tracetree_event_header, start_time_ns) == 24, "offset mismatch");
_Static_assert(offsetof(struct tracetree_event_header, cgroup_id) == 32, "offset mismatch");
_Static_assert(offsetof(struct tracetree_event_header, scope_id) == 40, "offset mismatch");
_Static_assert(offsetof(struct tracetree_event_header, tgid) == 48, "offset mismatch");
_Static_assert(offsetof(struct tracetree_event_header, tid) == 52, "offset mismatch");
_Static_assert(offsetof(struct tracetree_event_header, ppid) == 56, "offset mismatch");
_Static_assert(offsetof(struct tracetree_event_header, uid) == 60, "offset mismatch");
_Static_assert(offsetof(struct tracetree_event_header, comm) == 64, "offset mismatch");

_Static_assert(offsetof(struct tracetree_event_exec, filename) == 88, "offset mismatch");
_Static_assert(offsetof(struct tracetree_event_exec, argv) == 344, "offset mismatch");
_Static_assert(offsetof(struct tracetree_event_openat, path) == 100, "offset mismatch");
_Static_assert(offsetof(struct tracetree_event_connect, addr) == 96, "offset mismatch");
_Static_assert(offsetof(struct tracetree_event_connect, unix_path) == 120, "offset mismatch");

#endif /* __TRACETREE_EBPF_EVENTS_H__ */
