# TraceTree eBPF Event Contract & Schema Specification

**Document Version:** 1.0.0  
**Contract Version:** `TRACETREE_EVENT_VERSION = 1`  
**Header Source:** [`ebpf/events.h`](file:///Users/tejasprasad/TraceTree/ebpf/events.h)  
**Python Decoder:** [`monitor/ebpf_schema.py`](file:///Users/tejasprasad/TraceTree/monitor/ebpf_schema.py)  
**Verification Suite:** [`tests/test_ebpf_schema.py`](file:///Users/tejasprasad/TraceTree/tests/test_ebpf_schema.py)

---

## 1. Existing Strace Pipeline Schema

The existing TraceTree strace monitoring pipeline is defined in [`monitor/parser.py`](file:///Users/tejasprasad/TraceTree/monitor/parser.py) and consumed downstream by [`graph/builder.py`](file:///Users/tejasprasad/TraceTree/graph/builder.py) and behavioral signature detectors.

### 1.1 Output Shape of `monitor.parser.parse_strace_log()`
Lines 785–794 of `monitor/parser.py` assemble the primary `parsed_data` dictionary:

```python
return {
    "processes": processes,
    "parent_map": parent_map,
    "events": syscalls_executed,
    "flags": list(set(suspicious_flags)),
    "network_destinations": network_destinations,
    "total_severity_score": round(total_severity, 2),
    "has_timestamps": _has_timestamps,
    "event_count": len(syscalls_executed),
}
```

### 1.2 Field-by-Field Breakdown of Strace Structures

| Key | Type | Producing Code in `monitor/parser.py` | Consuming Code in `graph/builder.py` | Description |
| :--- | :--- | :--- | :--- | :--- |
| `processes` | `Dict[str, Dict[str, Any]]` | Lines 398–409 | Lines 51–54 | Keyed by process PID string. Contains process metadata and resource tracking. |
| `processes[pid]["pid"]` | `str` | Line 400 | Line 53 | Process identifier string. |
| `processes[pid]["command"]` | `str` | Lines 401, 454 | Line 52 | Binary basename (e.g. `"python3"`, `"curl"`, or fallback `"unknown"`). |
| `processes[pid]["children"]` | `List[str]` | Line 439 | Line 52 | PIDs of child processes spawned via `clone`/`fork`/`vfork`. |
| `processes[pid]["network"]` | `List[str]` | Line 612 | (Observability) | Network destinations contacted by this PID (`"host:port"`). |
| `processes[pid]["files"]` | `List[str]` | Line 515 | (Observability) | File paths accessed via `openat`. |
| `processes[pid]["syscall_counts"]` | `Dict[str, int]` | Line 408 | (Observability) | Frequency map of executed syscalls. |
| `parent_map` | `Dict[str, str]` | Line 438 | Lines 56–60 | Mapping from child PID string to parent PID string (`{child_pid: parent_pid}`). |
| `events` | `List[Dict[str, Any]]` | Lines 417–429 | Lines 63–150 | Ordered stream of normalized syscall events. |
| `flags` | `List[str]` | Lines 467, 521, 627, 721, 779 | (Alerting) | Human-readable security alert strings. |
| `network_destinations` | `List[str]` | Lines 616, 790 | Line 255 | List of destination strings across all processes. |
| `total_severity_score` | `float` | Lines 762, 791 | Line 251 | Accumulated threat score rounded to 2 decimals. |
| `has_timestamps` | `bool` | Lines 392, 792 | (Graph layout) | Flag indicating whether events have timing data. |
| `event_count` | `int` | Line 793 | (Stats) | Total number of recorded events. |

### 1.3 Per-Event Schema (`events` array items)
Constructed by `_make_event` in `monitor/parser.py` lines 417–429:

- `pid` (`str`): Process ID string.
- `type` (`str`): Syscall name or category (`"execve"`, `"openat"`, `"connect"`, `"clone"`, `"ptrace"`, etc.).
- `target` (`str`): Primary target of the syscall (file path, IP:port, child PID, or ptrace arguments).
- `severity` (`float`): Static or dynamic risk score (e.g. 9.0 for `ptrace`, 8.0 for `/etc/shadow`, 7.0 for unexpected binaries).
- `details` (`Dict[str, Any]`): Arbitrary key-value metadata:
  - For `connect`: `category` (`"loopback"|"private"|"public"|"suspicious"`), `risk_score` (`float`), `port` (`int`).
  - For `openat`: `sensitive` (`bool`), `dfd` (`int`), `flags` (`int`), `mode` (`int`), `retval` (`int`).
- `timestamp` (`str`): Wall clock or relative timestamp string.
- `sequence_id` (`int`): Strictly monotonic event index starting at 1.
- `relative_ms` (`float`): Milliseconds elapsed since the first recorded event.

---

## 2. New eBPF Event Table

The eBPF event ABI is defined in `ebpf/events.h` as plain, fixed-size C structures without pointers or implicit padding. Every structure contains an 80-byte common header followed by event-specific payload data. All structs are verified at compile time with `_Static_assert` for both total size and field byte offsets.

### 2.1 Common Header (`struct tracetree_event_header`, 80 Bytes)

```c
struct tracetree_event_header {
    __u32 version;         /* offset 0,  size 4 */
    __u16 event_type;      /* offset 4,  size 2 */
    __u16 size;            /* offset 6,  size 2 */
    __u32 flags;           /* offset 8,  size 4 */
    __u32 cpu;             /* offset 12, size 4 */
    __u64 ts_ns;           /* offset 16, size 8 */
    __u64 start_time_ns;   /* offset 24, size 8 */
    __u64 cgroup_id;       /* offset 32, size 8 */
    __u64 scope_id;        /* offset 40, size 8 */
    __u32 tgid;            /* offset 48, size 4 */
    __u32 tid;             /* offset 52, size 4 */
    __u32 ppid;            /* offset 56, size 4 */
    __u32 uid;             /* offset 60, size 4 */
    char  comm[16];        /* offset 64, size 16 */
};
```

#### Field Rationale
- `version`: Protocol version (`TRACETREE_EVENT_VERSION = 1`). Userspace rejects mismatches immediately.
- `event_type`: Numeric identifier (`TRACETREE_EVENT_*`) indicating payload type.
- `size`: Total byte size of the event. Enables stream boundary validation and zero-copy slicing.
- `flags`: Bitmask. `TRACETREE_FLAG_TRUNCATED (1 << 0)` indicates path or argument truncation.
- `cpu`: SMP processor ID (`bpf_get_smp_processor_id()`) for per-CPU debugging and reordering analysis.
- `ts_ns`: Monotonic timestamp (`bpf_ktime_get_ns()`) for high-resolution inter-event timing.
- `start_time_ns`: Process birth monotonic time (`task_struct->start_boottime` or `bpf_ktime_get_ns()` on fork). Combined with `tgid`, forms the composite process key `(tgid, start_time_ns)` to eliminate PID reuse false positives.
- `cgroup_id`: Full 64-bit cgroup v2 ID (`bpf_get_current_cgroup_id()`). Avoids 32-bit truncation collision bugs present in older tools.
- `scope_id`: 64-bit reserved field (default 0). Currently unused; carries no enforcement capability.
- `tgid`: Thread Group ID (POSIX process ID).
- `tid`: Thread ID (POSIX thread ID / LWP).
- `ppid`: Real parent PID (`task_struct->real_parent->tgid`).
- `uid`: Task UID for privilege escalations (`bpf_get_current_uid_gid()`).
- `comm[16]`: Kernel task name (`bpf_get_current_comm()`).

---

### 2.2 Event Payloads

| Event Type Constant | Value | C Struct Name | Size (Bytes) | Probe / LSM Hook Point | Key Fields | Purpose |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `TRACETREE_EVENT_EXEC` | 1 | `struct tracetree_event_exec` | 856 | `sched_process_exec` / `bprm_check_security` | `retval` (__s32), `filename` (256B), `argv` (512B) | Detects binary execution, sub-command injection, supply-chain installation scripts. |
| `TRACETREE_EVENT_OPENAT` | 2 | `struct tracetree_event_openat` | 360 | `sys_enter_openat` / `file_open` | `dfd` (__s32), `flags` (__u32), `mode` (__u32), `retval` (__s32), `path` (256B) | Detects sensitive file reads (`/etc/shadow`, `.ssh/`, `.env`, AWS credentials). |
| `TRACETREE_EVENT_CONNECT` | 3 | `struct tracetree_event_connect` | 232 | `sys_enter_connect` / `socket_connect` | `sockfd` (__s32), `family` (__u16), `port` (__u16), `addr_class` (__u8), `addr` (16B), `unix_path` (108B) | Detects C2 egress, suspicious ports, internal network port scans, and UNIX socket hijacking. |
| `TRACETREE_EVENT_PTRACE` | 4 | `struct tracetree_event_ptrace` | 120 | `sys_enter_ptrace` | `request` (__s64), `target_pid` (__s64), `addr` (__u64), `data` (__u64), `retval` (__s64) | Critical anti-analysis / process memory tampering / code injection detector. |
| `TRACETREE_EVENT_EXIT` | 5 | `struct tracetree_event_exit` | 96 | `sched_process_exit` | `exit_code` (__s32), `signal` (__u32), `is_group_exit` (__u8) | Process lifecycle termination and cleanup tracking. |
| `TRACETREE_EVENT_FORK` | 6 | `struct tracetree_event_fork` | 104 | `sched_process_fork` | `child_tgid` (__u32), `child_tid` (__u32), `child_start_time_ns` (__u64), `clone_flags` (__u64) | Accurate process hierarchy / tree lineage assembly. |
| `TRACETREE_EVENT_LOST` | 7 | `struct tracetree_event_lost` | 112 | Ring buffer loss handler / rate limiter | `lost_count` (__u64), `window_start_ns` (__u64), `window_end_ns` (__u64), `reason_code` (__u32) | First-class telemetry for lost events (fail-noisy under load). |

---

### 2.3 Network Address Classification (`TRACETREE_ADDR_*`)

To eliminate expensive userspace IP parsing, the kernel BPF probe pre-classifies IP destinations into five discrete classes:

1. **`TRACETREE_ADDR_LOOPBACK` (1):**
   - IPv4 loopback subnet: `127.0.0.0/8` (entire CIDR block, including `127.0.0.1` and `127.0.0.53` for systemd-resolved).
   - IPv6 loopback: `::1/128`.
   - IPv4-mapped IPv6 loopback: `::ffff:127.0.0.0/104` (e.g. `::ffff:127.0.0.1`).
2. **`TRACETREE_ADDR_PRIVATE` (2):**
   - IPv4 RFC 1918 private subnets: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`.
   - IPv4 Link-Local / Cloud metadata: `169.254.0.0/16` (e.g. AWS/GCP instance metadata endpoint `169.254.169.254`).
   - IPv6 Unique Local Address (ULA): `fc00::/7`.
   - IPv6 Link-Local: `fe80::/10`.
   - IPv4-mapped IPv6 equivalents of the above (e.g. `::ffff:10.0.0.0/104`, `::ffff:169.254.0.0/112`).
3. **`TRACETREE_ADDR_PUBLIC` (3):**
   - Globally routable unicast IPv4 and IPv6 addresses.
   - IPv4-mapped IPv6 public addresses (`::ffff:x.x.x.x` where `x.x.x.x` is public).
4. **`TRACETREE_ADDR_UNIX` (4):**
   - `AF_UNIX` domain sockets (filesystem paths or abstract namespace).
5. **`TRACETREE_ADDR_OTHER` (5):**
   - Multicast (`224.0.0.0/4`, `ff00::/8`), broadcast (`255.255.255.255`), unspecified (`0.0.0.0`, `::`), netlink, packet, or unrecognized address family.

---

## 3. Field Mapping to `parsed_data`

The translation from eBPF events to TraceTree's legacy `parsed_data` format is implemented in `monitor.ebpf_schema.map_ebpf_to_parsed_data()`:

| `parsed_data` Field | eBPF Source Field(s) | Transformation / Logic |
| :--- | :--- | :--- |
| `processes[pid]["pid"]` | `header.tgid`, `header.start_time_ns` | Formatted as string `str(header.tgid)` for the first incarnation. Disambiguated as `f"{tgid}#{start_time_ns}"` when PID is reused by a distinct process. |
| `processes[pid]["command"]` | `exec.filename` or `header.comm` | Basename of executable (`filename.split("/")[-1]`) or fallback `header.comm`. |
| `processes[pid]["children"]` | `fork.child_tgid` | Appended to parent's children list as string. |
| `processes[pid]["network"]` | `connect.destination` | Formatted IP:port string (`"1.2.3.4:443"`, `"[::1]:8080"`, or unix socket path). |
| `processes[pid]["files"]` | `openat.path` | File path string appended to `files` list. |
| `processes[pid]["syscall_counts"]` | `header.event_type` | Increments count for `"execve"`, `"openat"`, `"connect"`, `"fork"`, `"ptrace"`, `"exit"`, `"lost"`. |
| `processes[gap_id]` | `lost.lost_count`, `lost.reason_code` | Synthetic process node `f"gap_{pid}_{seq}"` carrying `[GAP: N events lost (reason)]` to ensure telemetry drops are visually represented in the process graph. |
| `parent_map[child]` | `fork.child_tgid`, `header.tgid` | Sets `parent_map[child_key] = parent_key`. Also links synthetic gap nodes to parent process. |
| `events[i]["pid"]` | `header.tgid`, `header.start_time_ns` | Process ID string (bare PID or disambiguated key). |
| `events[i]["type"]` | `header.event_type` | Mapped to `"execve"`, `"openat"`, `"connect"`, `"fork"`, `"ptrace"`, `"exit"`, `"lost"`. |
| `events[i]["target"]` | Payload specific | `filename` for exec; `path` for openat; `destination` for connect; `child_pid=X` for fork; `target_pid=X,req=Y` for ptrace; `exit_code=X` for exit. |
| `events[i]["severity"]` | Payload + threat tables | Evaluated against `BENIGN_BINARIES`, `is_sensitive_path()`, `SUSPICIOUS_PORTS`, and static severity weights (e.g. 9.0 for ptrace). |
| `events[i]["addr_class"]` | `connect.addr_class` | Integer code (1..5) for connect events; `None` for other events. |
| `events[i]["addr_class_name"]` | `connect.addr_class` | String name (`"loopback"`, `"private"`, `"public"`, `"unix"`, `"other"`) for connect events; `None` for others. |
| `events[i]["details"]` | Payload fields + eBPF context | Contains `cgroup_id`, `scope_id`, `tid`, `start_time_ns`, `cpu`, plus syscall details (`sensitive`, `category`, `risk_score`, `port`, `dfd`, `addr_class`, etc.). |
| `events[i]["timestamp"]` | `header.ts_ns` | Formatted relative timing string (`"+X.XXXms"`). |
| `events[i]["sequence_id"]` | Monotonic loop counter | 1-based sequential integer. |
| `events[i]["relative_ms"]` | `header.ts_ns - first_ts_ns` | Monotonic nanoseconds converted to relative milliseconds: `(ts_ns - first_ts_ns) / 1,000,000.0`. |
| `flags` | Suspicious behavior heuristics | High-severity alerts appended (unexpected binary, sensitive path read, suspicious port, ptrace injection, telemetry drops). |
| `network_destinations` | `connect.destination` | Unique network destinations list. |
| `total_severity_score` | Accumulated severity | Sum of all event severity scores rounded to 2 decimal places. |
| `has_timestamps` | Non-empty events list | Always `True` when eBPF events are present. |
| `event_count` | Length of event stream | Total number of decoded events. |

---

## 4. Versioning & ABI Stability Policy

1. **Explicit Version Constant:**
   Every event structure embeds `version` as its first 32-bit field. Currently `TRACETREE_EVENT_VERSION = 1`.
2. **Zero Breaking Changes Within a Version:**
   Any modification to structure sizes, field offsets, field semantics, or enum values constitutes a breaking ABI change and **strictly requires bumping `TRACETREE_EVENT_VERSION`**.
3. **Fail-Noisy Decoder:**
   The userspace decoder in `monitor/ebpf_schema.py` explicitly rejects buffers with unknown versions (`EbpfDecodeError`). It will never attempt to guess or parse misaligned structures.
4. **Compile-Time Enforcement:**
   `ebpf/events.h` includes `_Static_assert` for the size of every structure and the offset of critical fields. Clang or GCC compilation will fail before any binary can be produced if struct padding diverges.
5. **Runtime Parity Enforcement:**
   `tests/test_ebpf_schema.py` verifies runtime byte offsets and struct sizes against the C specification in every test run.

---

## 5. Open Questions & Strace Ambiguities Addressed

1. **PID Recycling Ambiguity:**
   *Strace Limitation:* Strace only outputs integer PIDs. In long-running agent workloads or rapid sub-process spawning, a PID is frequently recycled by the kernel, causing the process tree in `graph/builder.py` to erroneously merge independent lifecycles or create circular clone edges.  
   *eBPF Resolution:* `struct tracetree_event_header` captures `start_time_ns` (process birth time). In `monitor.ebpf_schema.map_ebpf_to_parsed_data()`, the first incarnation of a PID preserves the bare PID string (e.g. `"1001"`) for backward compatibility with strace pipelines, while any subsequent incarnation with a different `start_time_ns` is disambiguated as `f"{tgid}#{start_time_ns}"` (e.g. `"1001#2000000"`). This guarantees distinct Cytoscape process nodes in the cascade graph.
2. **Path Truncation Limits:**
   *Design Decision:* `TRACETREE_PATH_MAX` is fixed at 256 bytes to keep structures comfortably under the kernel ringbuf reservation limit without dynamic allocations. For paths exceeding 256 characters, `TRACETREE_FLAG_TRUNCATED` is set in `header.flags`. Downstream consumers receive the leading 255 characters with NUL termination.
3. **Network DNS vs Raw IP:**
   *Strace Limitation:* Strace captured `getaddrinfo` hostnames because glibc communicated with local resolver sockets.  
   *eBPF Reality:* eBPF socket probes hook `sys_enter_connect` / `socket_connect`, capturing raw IPv4/IPv6 addresses and ports directly from `struct sockaddr`. Domain name resolution must be correlated via DNS response telemetry or reverse IP lookup if hostname labels are needed in Cytoscape.
4. **Container Host Noise Isolation:**
   *Strace Limitation:* Strace attached to an entire PID namespace or process subtree, capturing unrelated host or background daemon activity.  
   *eBPF Resolution:* `cgroup_id` provides full 64-bit cgroup v2 filtering, allowing the kernel probe to drop host events at entry before ring buffer allocation.
5. **Scope ID Status:**
   *Contract Decision:* `scope_id` in `struct tracetree_event_header` is reserved and unused (default 0). It has **no enforcement capability** in this contract; it exists solely as alignment-preserving reserved space for potential future userspace telemetry correlation.
6. **IPv4-Mapped IPv6 Normalization:**
   *Open Question:* In dual-stack Linux sockets (`AF_INET6`), connections to IPv4 destinations are represented as IPv4-mapped IPv6 addresses (e.g. `::ffff:127.0.0.1`, `::ffff:10.0.0.1`). The kernel probe assigns `TRACETREE_ADDR_LOOPBACK` or `TRACETREE_ADDR_PRIVATE` using prefix matching (`::ffff:127.0.0.0/104`, etc.). The open question for downstream Cytoscape visualization is whether userspace should unmap `::ffff:x.x.x.x` into dotted-quad notation or retain the literal IPv6 string.
7. **LOST Telemetry Visibility in DAG:**
   *Graph Representation:* When ring buffer drops occur, `map_ebpf_to_parsed_data()` surfaces the drop both in `parsed_data["flags"]` and as a synthetic gap node `gap_<pid>_<seq>` with node type `"gap"` and edge label `"telemetry_gap"` connected via `parent_map` to the originating process. This ensures telemetry gaps are immediately visible in the cascade graph without polluting process node counts or clone edge counts.
8. **Cloud Metadata IP (`169.254.169.254`):**
   *Handling in Contract V1:* Classified under `TRACETREE_ADDR_PRIVATE` (Link-Local) in the frozen C header ABI. In userspace, `map_ebpf_to_parsed_data()` inspects `addr_bytes` to flag `169.254.169.254` with high severity (10.0), sets `is_cloud_metadata = True`, and categorizes the node as `"cloud_metadata"`.
   *Change Request:* Adding a dedicated `TRACETREE_ADDR_METADATA = 6` value is formally proposed for Contract Version 2 in [`docs/event_contract_change_request.md`](file:///Users/tejasprasad/TraceTree/docs/event_contract_change_request.md).
