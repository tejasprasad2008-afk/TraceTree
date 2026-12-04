# TraceTree eBPF Engine (Phase 3b-kernel)

This directory contains the in-kernel eBPF observation engine (`tracetree.bpf.c`), userspace loader (`loader.c`), and fixed ABI event contract (`events.h`).

---

## Architecture & Hygiene

1. **Clean-Room Design**:
   - Re-implements battle-tested patterns (two-stage process lifecycle eviction, ring buffer memory zeroing, ancestor cgroup scope filtering) without copying GPL userspace code or Tracee's internal structs.
   - BPF program license string is `"GPL"`, as required for kernel BPF helper compatibility (`bpf_ringbuf_reserve`, etc.).
2. **Container Scope & Host Noise Elimination**:
   - Uses a userspace-written 64-bit cgroup v2 hash map (`cgroup_scope_map`).
   - At each probe entry, checks `bpf_get_current_cgroup_id()` and ancestor levels via `bpf_get_current_ancestor_cgroup_id(level)`.
   - Returns immediately before reserving ring buffer space if the task is out of scope.
3. **Buffer Hygiene & Memory Zeroing**:
   - Uses `bpf_ringbuf_reserve`, checks for `NULL`, and performs explicit zero-initialization (`__builtin_memset`) on the entire struct before field assignment to eliminate kernel memory / stack leakage.
4. **Unconditional Loss Accounting**:
   - On `bpf_ringbuf_reserve` failure, increments a per-CPU drop counter (`drop_stats`).
   - When the next reserve succeeds, emits a `TRACETREE_EVENT_LOST` event with drop count, start/end timestamps, and reason code (`TRACETREE_LOST_RESERVE_FAIL`).
5. **PID Reuse Mitigation (Composite Identity)**:
   - Reads `start_time_ns` from the thread group leader (`group_leader->start_boottime` or `real_start_time` via CO-RE `bpf_core_field_exists`).
   - Verifies composite identity `(tgid, start_time_ns)` in `proc_info_map`.
   - On fork, copies state by identity.
   - Two-stage eviction: deletes thread state in `sched_process_exit`, but retains process state until `sched_process_free` fires for `pid == tgid`.
6. **connect Probe TOCTOU Warning**:
   - Reading `sockaddr` user memory at `sys_enter_connect` is inherently racy (TOCTOU). Userspace memory can be modified concurrently between `sys_enter` and the kernel's actual copy.
   - This phase is for **observation only**; it does not claim to prevent tampering.

---

## Build Steps

Build is verified on Linux (arm64/x86_64, kernel ≥ 5.15 with BTF enabled).

```bash
# 1. Sync ebpf directory to build target
rsync -av --delete ebpf/ kali-spike:~/tt-kernel-build/

# 2. Build unprivileged (generates vmlinux.h, tracetree.bpf.o, tracetree.skel.h, loader)
ssh kali-spike 'cd ~/tt-kernel-build && make clean && make'
```

---

## Verification Matrix: TESTED vs UNTESTED

| Component / Feature | Status | Verification Method |
| :--- | :--- | :--- |
| `events.h` ABI Sizes & Offsets | **TESTED** | `tests/test_ebpf_schema.py` (27/27 passed) & C `_Static_assert` |
| Address Classification Logic (5 classes) | **TESTED** | `tests/test_ebpf_schema.py::test_addr_class_carried` |
| Ringbuf Lost Event Decoding & Graph Gap Nodes | **TESTED** | `tests/test_ebpf_schema.py::test_lost_visible_in_graph` |
| PID-Reuse Disambiguation & Lifecycle | **TESTED** | `tests/test_ebpf_schema.py::test_pid_reuse_*` |
| `tracetree.bpf.c` Compilation (CO-RE, arm64) | **TESTED** | Built on Kali 6.19 (`kali-spike`) with Clang 21 |
| `tracetree.skel.h` Skeleton Generation | **TESTED** | Generated via `bpftool gen skeleton` on Kali |
| `loader.c` Userspace Compilation | **TESTED** | Compiled with GCC and linked against `libbpf` on Kali |
| In-Kernel Probe Attachment & Live Tracing | **UNTESTED** | In-kernel loading was not executed (per TASK.md constraint) |
| Live Cgroup Filtering against Running Container | **UNTESTED** | Requires root / CAP_BPF container execution |
