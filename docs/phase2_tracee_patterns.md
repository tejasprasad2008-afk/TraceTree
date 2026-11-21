# Phase 2: Tracee Kernel Hygiene Patterns & Architectural Audit

**Audit Target**: `aquasecurity/tracee`  
**Pinned Commit SHA**: `2f9dc40c20b17c2ba27f6d92b25e62790bd48a62` (`main`)  
**Scope**: Read-only architectural extraction of battle-tested eBPF kernel hygiene patterns to inform TraceTree's upcoming eBPF engine (`ebpf/tracetree.bpf.c`).  
**Standard**: Clean-room pseudocode, primary-source line citations at pinned SHA, explicit licensing demarcation, and known pitfall mapping.

---

## Pattern 1: Container Context Resolution & Scope Filtering

### 1.1 What It Does
Tracee resolves execution cgroup IDs across cgroup v1 and v2, tracks a container lifecycle state machine (`CREATED` $\rightarrow$ `STARTED` $\rightarrow$ deleted), marks a `CONTAINER_STARTED_FLAG` on the in-flight event context, and evaluates policy scope bitmasks in `filtering.h` so that probes exit early before submitting events to userspace.

### 1.2 Why It Matters
Host-level daemons (systemd, cron, kubelet) execute thousands of syscalls per second. Emitting every host event to userspace for filtering saturates the perf/ring buffer, causing event drops for targeted workloads. In-kernel scope filtering discards un-targeted events before buffer output.

### 1.3 Verified Evidence (SHA: `2f9dc40c`)

* **Dual Cgroup v1/v2 ID Resolution**: `pkg/ebpf/c/common/cgroups.h:60-79`
  * cgroup v2: Calls helper `bpf_get_current_cgroup_id()` [VERIFIED].
  * cgroup v1: Traverses `task->cgroups->subsys[0]->cgroup` via `BPF_CORE_READ` and reads `kernfs_node->id` [VERIFIED].

* **The Container Lifecycle State Machine**:
  Defined in `pkg/ebpf/c/types.h:290-294`:
  ```c
  enum container_state_e {
      CONTAINER_EXISTED, // container existed before tracee was started
      CONTAINER_CREATED, // new cgroup path created
      CONTAINER_STARTED  // a process in the cgroup executed a new binary
  };
  ```
  1. **`CONTAINER_CREATED`**: When a container runtime creates a cgroup directory, `raw_tracepoint/cgroup_mkdir` (`pkg/ebpf/c/tracee.bpf.c:7232-7260`) extracts the lower 32 bits of the cgroup ID (`cgroup_id_lsb`) and updates `containers_map` (`pkg/ebpf/c/maps.h:21-27`, key: `u32`, val: `u8`) with state `CONTAINER_CREATED` [VERIFIED].
  2. **`CONTAINER_STARTED`**: On binary execution inside the cgroup, `raw_tracepoint/sched_process_exec` (`pkg/ebpf/c/tracee.bpf.c:1417-1428`) checks:
     ```c
     if (p.task_info->container_state == CONTAINER_CREATED) {
         u32 mntns = get_task_mnt_ns_id(p.event->task);
         struct task_struct *parent = get_parent_task(p.event->task);
         u32 parent_mntns = get_task_mnt_ns_id(parent);
         if (mntns != parent_mntns) {
             u32 cgroup_id_lsb = p.event->context.task.cgroup_id;
             u8 state = CONTAINER_STARTED;
             bpf_map_update_elem(&containers_map, &cgroup_id_lsb, &state, BPF_ANY);
             p.task_info->container_state = state;
             p.event->context.task.flags |= CONTAINER_STARTED_FLAG;
             p.task_info->context.flags |= CONTAINER_STARTED_FLAG;
         }
     }
     ```
     Transition requires a mount namespace change relative to the parent process (`mntns != parent_mntns`), signaling that container filesystem isolation is active [VERIFIED].
  3. **Deletion**: On container termination, `raw_tracepoint/cgroup_rmdir` (`pkg/ebpf/c/tracee.bpf.c:7268-7295`) calls `bpf_map_delete_elem(&containers_map, &cgroup_id_lsb)` [VERIFIED].

* **Flag Setting in Event Context (No Early Return Here)**:
  In `pkg/ebpf/c/common/context.h:174-184`:
  ```c
  u32 cgroup_id_lsb = p->event->context.task.cgroup_id;
  u8 *state = bpf_map_lookup_elem(&containers_map, &cgroup_id_lsb);
  if (state != NULL) {
      p->task_info->container_state = *state;
      switch (*state) {
          case CONTAINER_STARTED:
          case CONTAINER_EXISTED:
              p->event->context.task.flags |= CONTAINER_STARTED_FLAG;
      }
  }
  ```
  `containers_map` is only used to set the `container_state` and `CONTAINER_STARTED_FLAG` on the event struct. **No early return or event discard occurs inside `context.h`** [VERIFIED].

* **Where Discard Actually Occurs**:
  Events are discarded downstream during policy evaluation in `pkg/ebpf/c/common/filtering.h`:
  1. `match_scope_filters()` (`pkg/ebpf/c/common/filtering.h:200-230`) checks if container filtering is enabled (`policies_cfg->cont_filter_enabled` or `cont_started_filter_enabled`). If the event lacks `CONTAINER_STARTED_FLAG`, the matching bitmask for that policy is cleared [VERIFIED].
  2. `evaluate_scope_filters()` (`pkg/ebpf/c/common/filtering.h:457-463`) updates `p->event->context.matched_policies &= matched_policies` and returns whether any policy matched [VERIFIED].
  3. In `pkg/ebpf/c/tracee.bpf.c`, individual probes check `if (!evaluate_scope_filters(&p)) return 0;` (e.g. lines 1571, 2287) or check `if (!policies_matched(p.event)) return 0;` before calling `events_perf_submit()` [VERIFIED]. If no policy matched (e.g. host noise when container scope is configured), the probe exits immediately without writing to the perf/ring buffer [VERIFIED].

### 1.4 Clean-Room Pseudocode
```text
FUNCTION init_event_container_flags(task, event):
    LET cgroup_id = CALL bpf_get_current_cgroup_id()
    // NOTE: 32-bit truncation of 64-bit kernel cgroup ID
    LET cgroup_id_lsb = LOWER_32_BITS(cgroup_id)

    LET state = MAP_LOOKUP(containers_map, &cgroup_id_lsb)
    IF state IS NOT NULL:
        IF state == CONTAINER_STARTED OR state == CONTAINER_EXISTED:
            event->task.flags |= CONTAINER_STARTED_FLAG

FUNCTION evaluate_and_discard_event(event, policies_config):
    LET matched_bitmap = ALL_ONES_64BIT

    IF policies_config->container_filter_enabled:
        LET has_flag = (event->task.flags & CONTAINER_STARTED_FLAG) != 0
        matched_bitmap &= bool_filter_matches(has_flag)

    event->matched_policies &= matched_bitmap

    // Actual discard happens here:
    IF event->matched_policies == 0:
        RETURN DISCARD_EARLY // Probe exits without calling submit

    RETURN SUBMIT_TO_BUFFER
```

### 1.5 Known Pitfalls
1. **32-Bit Cgroup ID Truncation & Collision Risk**: Tracee defines `containers_map` with `__type(key, u32)` (`pkg/ebpf/c/maps.h:24`) and keys it by `u32 cgroup_id_lsb` (`pkg/ebpf/c/common/context.h:174`). Linux kernel cgroup IDs are 64-bit integers (`u64`). Truncating to 32 bits creates a birthday-paradox collision hazard on long-running systems with thousands of ephemeral containers, where unrelated cgroups map to the same LSB key [VERIFIED].
2. **Mount Namespace Detection Latency**: Requiring `mntns != parent_mntns` in `sched_process_exec` means operations occurring *before* the first execve (e.g., container setup commands run by the runtime in the new cgroup before pivot_root) remain in `CONTAINER_CREATED` and are not classified as `CONTAINER_STARTED` [VERIFIED].

---

## Pattern 2: Buffer Hygiene, Memory Zeroing & Event Loss Accounting

### 2.1 What It Does
Tracee avoids the 512-byte eBPF stack limit by using per-CPU scratch maps, forces compiler register bounds checks on dynamic event sizes, zeroes sensitive task contexts, and provides an optional compile-time metric hook for event submission failures.

### 2.2 Why It Matters
* **Verifier Stack Bounds**: Stack allocations > 512 bytes cause verifier rejection. Event structs exceed 1 KB.
* **Kernel Pointer Leakage**: Buffers allocated in per-CPU maps or reserved via ring buffers retain stale bytes from previous invocations unless explicitly wiped.
* **Loss Visibility**: When the perf/ring buffer is full, `bpf_perf_event_output()` returns `-ENOBUFS` or `-EBUSY`. Without explicit return code checks, drops are silent.

### 2.3 Verified Evidence (SHA: `2f9dc40c`)
* **Per-CPU Scratch Allocation**: `pkg/ebpf/c/common/context.h:124-129` retrieves `p->event = bpf_map_lookup_elem(&event_data_map, &zero)` from a per-CPU array map [VERIFIED].
* **Explicit Zero-Initialization**: `pkg/ebpf/c/common/context.h:133` executes `__builtin_memset(&p->event->context.task, 0, sizeof(p->event->context.task))` before field assignment to prevent stale field leakage [VERIFIED].
* **Inline Register Clamping**: `pkg/ebpf/c/common/buffer.h:721-726` enforces register bounds for Clang via inline assembly:
  ```c
  asm volatile("if %[size] < %[max_size] goto +1;\n"
               "%[size] = %[max_size];\n"
               : : [size] "r"(size), [max_size] "i"(MAX_EVENT_SIZE));
  ```
  This guarantees that the BPF verifier knows `size <= MAX_EVENT_SIZE` before calling `bpf_perf_event_output` [VERIFIED].
* **Compile-Time Optional Loss Accounting**:
  In `pkg/ebpf/c/common/buffer.h:672-705`:
  ```c
  #ifdef METRICS
  struct events_stats {
      __uint(type, BPF_MAP_TYPE_HASH);
      __uint(max_entries, MAX_EVENT_ID);
      __type(key, u32);
      __type(value, event_stats_values_t);
  } events_stats SEC(".maps");
  #endif

  statfunc void update_event_stats(u32 event_id, long perf_ret)
  {
  #ifdef METRICS
      event_stats_values_t *evt_stat = bpf_map_lookup_elem(&events_stats, &event_id);
      if (unlikely(evt_stat == NULL))
          return;

      __sync_fetch_and_add(&evt_stat->attempts, 1);
      if (perf_ret < 0)
          __sync_fetch_and_add(&evt_stat->failures, 1);
  #endif
  }
  ```
  **CRITICAL**: Failure accounting is **NOT always-on**. It is compiled in **only if `METRICS` is defined** at build time. In standard non-metrics builds, `update_event_stats()` is an empty stub and buffer drops fail silently at the kernel layer [VERIFIED].

### 2.4 Clean-Room Pseudocode
```text
FUNCTION submit_with_loss_tracking(ctx, event_id, event_buf, total_size):
    // Force compiler to keep size within verifier bounds
    CLAMP_REGISTER(total_size, MAX_EVENT_SIZE)

    LET ret = CALL bpf_perf_event_output(ctx, &events_map, BPF_F_CURRENT_CPU, event_buf, total_size)

    #IFDEF METRICS_ENABLED:
        LET stat = MAP_LOOKUP(event_stats_map, &event_id)
        IF stat IS NOT NULL:
            ATOMIC_ADD(stat->attempts, 1)
            IF ret < 0:
                ATOMIC_ADD(stat->failures, 1)
    #ENDIF

    RETURN ret
```

### 2.5 Known Pitfalls
1. **Disabled Metrics in Production**: If builds omit `-DMETRICS`, the kernel emits zero drop signals. Userspace only learns of drops if the perf reader library itself detects buffer sequence skips.
2. **Per-CPU Scratch Overwrites on Re-entrancy**: If a kprobe interrupts a tracepoint executing on the same CPU, both probes read from `event_data_map[0]`. Tracee mitigates this by maintaining multiple scratch slots (`p->scratch_idx`) [VERIFIED].

---

## 3. CO-RE, BTF Fallbacks & Kernel Feature Probing

### 3.1 What It Does
Tracee implements portable CO-RE by checking in a reference `vmlinux.h`, supplying missing kernel macros via a companion header, providing struct flavors for kernel struct definition changes, embedding a BTFhub archive for non-BTF kernels, and testing probe requirements before attachment.

### 3.2 Why It Matters
* `vmlinux.h` generated from BTF contains struct definitions but **no preprocessor macros** (`#define`). Common network and filesystem macros fail to compile without manual header supplements.
* Linux 4.19–5.4 distros (CentOS 7/8, Amazon Linux 2, Debian 10) lack `/sys/kernel/btf/vmlinux`. Hard-failing on missing BTF excludes legacy enterprise environments.
* Attaching kprobes or LSM hooks to non-existent kernel symbols panics the loader.

### 3.3 Verified Evidence (SHA: `2f9dc40c`)
* **Checked-in Universal Header**: `pkg/ebpf/c/vmlinux.h:1-25` is checked into the repository with `#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)` [VERIFIED].
* **Missing Macro Polyfill**: `pkg/ebpf/c/vmlinux_missing.h:1-35` defines missing macros (`inet_daddr`, `inet_rcv_saddr`, `inet_dport`, `sk_node`, `sk_refcnt`) that do not exist in BTF dumps [VERIFIED].
* **Struct Flavors for Breaking Changes**: `pkg/ebpf/c/vmlinux_flavors.h:15-35` defines `struct kernfs_node___older_v55` and `struct kernfs_node___rh8` to accommodate the change from `union kernfs_node_id` (pre-5.5) to `u64 id` (5.5+) and RHEL backports [VERIFIED].
* **BTFhub Legacy Fallback**: `pkg/cmd/initialize/bpfobject.go:109-131` extracts an embedded BTF file (`dist/btfhub/<os>/<version>/<arch>/<kernel>.btf`) if `/sys/kernel/btf/vmlinux` is missing, passing it to `bpf_object_open_opts.btf_custom_path` [VERIFIED].
* **Pre-Flight Probe Compatibility Matrix**: `pkg/ebpf/probes/compatibility.go:20-65` defines `ProbeCompatibility` requirements (`KernelVersionRequirement`, `KSymbolRequirement`, `LsmRequirement`). Probes verify symbols in `/proc/kallsyms` before attaching [VERIFIED].

### 3.4 Clean-Room Pseudocode
```text
FUNCTION init_bpf_loader_with_btf_fallback():
    IF FILE_EXISTS("/sys/kernel/btf/vmlinux"):
        RETURN bpf_object__open("tracetree.bpf.o")

    LET os_info = GET_OS_INFO()
    LET btf_path = EXTRACT_EMBEDDED_BTF(os_info.distro, os_info.kernel_release)
    IF btf_path IS NULL:
        RETURN ERROR("Kernel lacks BTF and no embedded BTFhub entry matches.")

    LET opts = NEW bpf_object_open_opts()
    opts.btf_custom_path = btf_path
    RETURN bpf_object__open_file("tracetree.bpf.o", opts)
```

---

## 4. Process State Lifecycle, Fork Keying & PID Reuse Mitigation

### 4.1 What It Does
Tracee separates thread state (`task_info_map`, keyed by `tid`) from process state (`proc_info_map`, keyed by `tgid`), records task start timestamps, clones parent metadata during fork, and uses a two-stage eviction pipeline (`sched_process_exit` $\rightarrow$ `sched_process_free`) to prevent stale PID reuse collisions.

### 4.2 Why It Matters
PIDs are recycled rapidly under high-churn workloads. If an eBPF map entry for an exited PID is not deleted, or is deleted while worker threads are still finishing, stale state is incorrectly linked to newly spawned unrelated processes.

### 4.3 Verified Evidence (SHA: `2f9dc40c`)
* **Dual Map Topology**:
  * `task_info_map`: Keyed by `host_tid` (`u32`, thread PID) [VERIFIED].
  * `proc_info_map`: Keyed by `host_pid` (`u32`, thread group ID / TGID) [VERIFIED].
* **Fork State Inheritance**: `pkg/ebpf/c/tracee.bpf.c:632-680` (`raw_tracepoint/sched_process_fork`):
  * Reads `parent = ctx->args[0]` and `child = ctx->args[1]` [VERIFIED].
  * Extracts monotonic start time: `child_start_time = get_task_start_time(child)` [VERIFIED].
  * Stores `task->context.start_time = child_start_time` in `task_info_map` [VERIFIED].
  * If the child is a new process (not another thread), copies parent process info from `proc_info_map[parent_pid]` to `proc_info_map[child_pid]` using `BPF_NOEXIST` [VERIFIED].
* **Stage 1 Thread Eviction**: `pkg/ebpf/c/tracee.bpf.c:1568-1575` (`raw_tracepoint/sched_process_exit`):
  * Deletes `task_info_map[host_tid]` [VERIFIED].
  * Checks `signal->live.counter == 0` for thread group exit, but **does NOT delete `proc_info_map[tgid]`** because child threads or asynchronous audit events may still be in-flight [VERIFIED].
* **Stage 2 Process Eviction**: `pkg/ebpf/c/tracee.bpf.c:1608-1620` (`raw_tracepoint/sched_process_free`):
  * Hooks `raw_tracepoint/sched_process_free` [VERIFIED].
  * Only when `pid == tgid` (the thread group leader's `task_struct` memory is actively being freed by the kernel) does it execute `bpf_map_delete_elem(&proc_info_map, &tgid)` [VERIFIED].

### 4.4 Clean-Room Pseudocode
```text
FUNCTION on_sched_process_fork(parent_task, child_task):
    LET child_tid = GET_TASK_HOST_PID(child_task)
    LET child_tgid = GET_TASK_HOST_TGID(child_task)
    LET parent_tgid = GET_TASK_HOST_TGID(parent_task)
    LET start_time = GET_TASK_START_TIME(child_task)

    LET thread_ctx = NEW task_info_t()
    thread_ctx.start_time = start_time
    thread_ctx.host_tid = child_tid
    MAP_UPDATE(task_info_map, &child_tid, &thread_ctx)

    IF child_tid == child_tgid:
        LET parent_proc = MAP_LOOKUP(proc_info_map, &parent_tgid)
        IF parent_proc IS NOT NULL:
            MAP_UPDATE(proc_info_map, &child_tgid, parent_proc, BPF_NOEXIST)

FUNCTION on_sched_process_exit(task):
    LET tid = GET_TASK_HOST_PID(task)
    // Stage 1: Evict thread state immediately
    MAP_DELETE(task_info_map, &tid)

FUNCTION on_sched_process_free(task):
    LET pid = GET_TASK_HOST_PID(task)
    LET tgid = GET_TASK_HOST_TGID(task)
    // Stage 2: Evict process record only when kernel frees task_struct memory
    IF pid == tgid:
        MAP_DELETE(proc_info_map, &tgid)
```

---

## 5. Licensing Analysis: Userspace vs eBPF C Code

### 5.1 Root Repository License
* **File**: `LICENSE` (root of repository) [VERIFIED]
* **License**: **Apache License, Version 2.0**
* **Applies to**: Userspace Go binaries, CLI, rule engine (`pkg/`, `cmd/`).

### 5.2 eBPF Kernel Code License
* **File**: `pkg/ebpf/c/tracee.bpf.c:3-5` [VERIFIED]
  ```c
  // Note: This file is licenced differently from the rest of the project
  // SPDX-License-Identifier: GPL-2.0
  // Copyright (C) Aqua Security inc.
  ```
* **Kernel SEC Header**: `pkg/ebpf/c/tracee.bpf.c:41` [VERIFIED]
  ```c
  char LICENSE[] SEC("license") = "GPL";
  ```
* **Applies to**: All C source files in `pkg/ebpf/c/`.

### 5.3 Legal Reuse Implications for TraceTree
* **Direct Code Reuse Forbidden**: Copying C code from `pkg/ebpf/c/` directly into TraceTree legally infects the project with **GPL-2.0**, incompatible with non-GPL distribution [VERIFIED].
* **Permitted Path**: Architectural patterns (two-stage eviction, per-CPU scratch maps, BTF fallbacks) must be **clean-room reimplemented** from scratch with independent data structures and naming conventions.

---

## 6. Mapping to TraceTree (`ebpf/tracetree.bpf.c`)

TraceTree will NOT copy Tracee's fragile 3-state runtime container state machine or 32-bit cgroup keys. Instead, TraceTree adopts a hardened, agent-focused design:

| Tracee Pattern | Targeted Probe Bug in TraceTree | TraceTree Planned Implementation in `ebpf/tracetree.bpf.c` |
| :--- | :--- | :--- |
| **Cgroup Filtering** | Host-Noise Flooding & 32-Bit Truncation Collision | **Userspace Target Map with 64-Bit Keys**: Use a BPF hash map `tracetree_cgroup_map` keyed by full `u64 cgroup_id`. Discard early at probe entry: lookup current cgroup and check ancestor cgroups via `bpf_get_current_ancestor_cgroup_id()` (kernel >= 5.7). Placing an agent runner into a cgroup automatically covers all child processes and threads without a complex 3-state machine. |
| **Buffer Scratch Maps** | Verifier Stack Limit (512B) & Stale Memory Leakage | **Per-CPU Scratch Array Map**: Allocate `tracetree_scratch_map` for large event structures; explicitly call `__builtin_memset` on the task context before reading fields. |
| **Atomic Event Stats** | Silent Buffer Loss in Provenance Graphs | **Always-On Drop Accounting**: Unlike Tracee's `#ifdef METRICS`, TraceTree will maintain an always-on atomic drop counter. When `bpf_ringbuf_reserve` fails, increment `drop_counter` so userspace graph builders can inject explicit `Taint/Gap` nodes. |
| **CO-RE Flavors & Polyfills** | Kernel Portability Failures across Distros | **Macro Polyfill**: Include a `vmlinux_missing.h` header for socket and filesystem macros not found in raw BTF dumps; support struct flavors for kernel variants. |
| **Two-Stage Process Eviction** | Stale PID Collisions & Severed Trees | **Exit / Free Separation**: Hook `sched_process_exit` to delete thread TIDs, but delay process TGID map eviction until `sched_process_free` fires when `pid == tgid`. |
| **Monotonic Timestamp Keying** | Recycled PID False Attribution | Store `bpf_ktime_get_ns()` alongside `tgid` in process maps to ensure that recycled PIDs produce disjoint graph vertices in TraceTree. |
