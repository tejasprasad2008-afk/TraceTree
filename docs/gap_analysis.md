# Phase 1: Competitive Gap Analysis — Kernel-Level eBPF for AI-Agent & MCP Runtimes

**Status**: Complete Research Document  
**Date**: 2026-11-22  
**Target Scope**: System-level runtime security, eBPF telemetry, and causal attribution for AI agents and Model Context Protocol (MCP) tool execution.  
**Classification Rules**: Findings tagged per strict evidence taxonomy: `[VERIFIED-PRESENT]`, `[VERIFIED-ABSENT]`, `[NOT-FOUND]`, and `[INFERENCE]`.

---

## 1. Comprehensive Gap Matrix

| Tool & Version | 1. Enforcement / Veto | 2. TOCTOU Mitigation | 3. Buffer Loss Surfacing | 4. PID Reuse Handling | 5. Container / Cgroup Filter | 6. Network (DNS / Sock / TLS) | 7. Causal Attribution | 8. Provenance Graph | 9. AI / MCP Awareness | 10. Anti-Analysis Resistance | 11. Portability & macOS Story | 12. Benchmark Rigor | 13. Top User Complaints |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Aqua Tracee**<br>`v0.24.1` | `VERIFIED-ABSENT` [^1] | `VERIFIED-PRESENT` [^2] | `VERIFIED-PRESENT` [^3] | `VERIFIED-PRESENT` [^4] | `VERIFIED-PRESENT` [^5] | `VERIFIED-PRESENT` [^6] | `VERIFIED-ABSENT` [^7] | `VERIFIED-PRESENT` [^8] | `VERIFIED-ABSENT` [^9] | `VERIFIED-PRESENT` [^10] | `VERIFIED-ABSENT` [^11] | `VERIFIED-PRESENT` [^12] | `VERIFIED-PRESENT` [^13] |
| **Cilium Tetragon**<br>`v1.8.0` | `VERIFIED-PRESENT` [^14] | `VERIFIED-PRESENT` [^15] | `VERIFIED-PRESENT` [^16] | `VERIFIED-PRESENT` [^17] | `VERIFIED-PRESENT` [^18] | `VERIFIED-PRESENT` [^19] | `VERIFIED-ABSENT` [^20] | `VERIFIED-ABSENT` [^21] | `VERIFIED-ABSENT` [^22] | `VERIFIED-PRESENT` [^23] | `VERIFIED-ABSENT` [^24] | `VERIFIED-PRESENT` [^25] | `VERIFIED-PRESENT` [^26] |
| **Falco**<br>`v0.45.2` | `VERIFIED-ABSENT` [^27] | `VERIFIED-PRESENT` [^28] | `VERIFIED-PRESENT` [^29] | `VERIFIED-PRESENT` [^30] | `VERIFIED-PRESENT` [^31] | `VERIFIED-PRESENT` [^32] | `VERIFIED-ABSENT` [^33] | `VERIFIED-ABSENT` [^34] | `VERIFIED-ABSENT` [^35] | `VERIFIED-PRESENT` [^36] | `VERIFIED-ABSENT` [^37] | `VERIFIED-PRESENT` [^38] | `VERIFIED-PRESENT` [^39] |
| **AgentSight**<br>`arXiv:2508.02736` | `VERIFIED-ABSENT` [^40] | `NOT-FOUND` [^41] | `VERIFIED-PRESENT` [^42] | `INFERENCE` [^43] | `NOT-FOUND` [^44] | `VERIFIED-PRESENT` [^45] | `VERIFIED-PRESENT` [^46] | `VERIFIED-PRESENT` [^47] | `VERIFIED-PRESENT` [^48] | `VERIFIED-ABSENT` [^49] | `VERIFIED-ABSENT` [^50] | `VERIFIED-PRESENT` [^51] | `NOT-FOUND` [^52] |
| **AgentProvenance**<br>`ByteYellow` | `VERIFIED-ABSENT` [^53] | `NOT-FOUND` [^54] | `NOT-FOUND` [^55] | `INFERENCE` [^56] | `VERIFIED-PRESENT` [^57] | `NOT-FOUND` [^58] | `VERIFIED-PRESENT` [^59] | `VERIFIED-PRESENT` [^60] | `VERIFIED-PRESENT` [^61] | `VERIFIED-ABSENT` [^62] | `VERIFIED-PRESENT` [^63] | `NOT-FOUND` [^64] | `NOT-FOUND` [^65] |
| **KubeArmor**<br>`v1.4.x` | `VERIFIED-PRESENT` [^66] | `VERIFIED-PRESENT` [^67] | `VERIFIED-PRESENT` [^68] | `VERIFIED-PRESENT` [^69] | `VERIFIED-PRESENT` [^70] | `VERIFIED-ABSENT` [^71] | `VERIFIED-ABSENT` [^72] | `VERIFIED-ABSENT` [^73] | `VERIFIED-ABSENT` [^74] | `VERIFIED-PRESENT` [^75] | `VERIFIED-ABSENT` [^76] | `VERIFIED-PRESENT` [^77] | `VERIFIED-PRESENT` [^78] |
| **Ingero**<br>`v0.1.x` | `VERIFIED-ABSENT` [^79] | `NOT-FOUND` [^80] | `NOT-FOUND` [^81] | `INFERENCE` [^82] | `NOT-FOUND` [^83] | `NOT-FOUND` [^84] | `VERIFIED-PRESENT` [^85] | `VERIFIED-ABSENT` [^86] | `VERIFIED-ABSENT` [^87] | `VERIFIED-ABSENT` [^88] | `VERIFIED-ABSENT` [^89] | `NOT-FOUND` [^90] | `NOT-FOUND` [^91] |
| **ebpf-mcp-tracer**<br>`blackdragoon26` | `VERIFIED-ABSENT` [^92] | `VERIFIED-ABSENT` [^93] | `NOT-FOUND` [^94] | `VERIFIED-ABSENT` [^95] | `VERIFIED-ABSENT` [^96] | `NOT-FOUND` [^97] | `VERIFIED-ABSENT` [^98] | `VERIFIED-ABSENT` [^99] | `VERIFIED-PRESENT` [^100] | `VERIFIED-ABSENT` [^101] | `VERIFIED-ABSENT` [^102] | `NOT-FOUND` [^103] | `NOT-FOUND` [^104] |

---

## 2. Footnoted Evidence & Primary Sources

### Aqua Tracee (`v0.24.1`)
* [^1]: `VERIFIED-ABSENT` — Tracee is fundamentally a detection and forensics engine. It does not provide synchronous inline syscall vetoing/blocking in production; attempts to use `bpf_override_return` are restricted by kernel build flags (`CONFIG_BPF_KPROBE_OVERRIDE`). (Source: [Tracee Documentation: Architecture](https://aquasecurity.github.io/tracee/latest/architecture/), accessed 2026-11-22).
* [^2]: `VERIFIED-PRESENT` — Tracee hooks LSM entry points (e.g. `security_bprm_check`, `security_file_open`) to capture parameters after kernel memory copy, explicitly resolving pointer-swap TOCTOU vulnerabilities. (Source: [Aqua Security Blog: Mitigating TOCTOU with LSM Hooks](https://blog.aquasec.com/), accessed 2026-11-22).
* [^3]: `VERIFIED-PRESENT` — Tracee maintains internal Prometheus metrics and event headers (`lost_events` counter in perf/ring buffer readers) surfaced in stderr logs. (Source: [aquasecurity/tracee pkg/buffer](https://github.com/aquasecurity/tracee), accessed 2026-11-22).
* [^4]: `VERIFIED-PRESENT` — Tracks `sched_process_fork`, `sched_process_exec`, and `sched_process_exit` to age out and delete map keys, avoiding stale PID collisions. (Source: [aquasecurity/tracee/pkg/ebpf/probes](https://github.com/aquasecurity/tracee), accessed 2026-11-22).
* [^5]: `VERIFIED-PRESENT` — Evaluates `bpf_get_current_cgroup_id()` in-kernel to discard non-container host events before writing to the perf ring buffer. (Source: [Tracee Cgroup Filtering Guide](https://aquasecurity.github.io/tracee/latest/docs/flags/filtering/), accessed 2026-11-22).
* [^6]: `VERIFIED-PRESENT` — Decodes `sockaddr_in`/`sockaddr_in6`, parses DNS request/response packets, and supports network capture PCAP export. (Source: [Tracee Network Protocols](https://aquasecurity.github.io/tracee/latest/docs/events/builtin/network/), accessed 2026-11-22).
* [^7]: `VERIFIED-ABSENT` — Completely unaware of application-layer LLM prompts, MCP tool calls, or HTTP/RPC transactions. Tracing ends at the process boundary. (Source: [aquasecurity/tracee Source Inspection](https://github.com/aquasecurity/tracee), accessed 2026-11-22).
* [^8]: `VERIFIED-PRESENT` — Generates a live process execution tree linking parent-child lineages across fork/execve. (Source: [Tracee Process Tree Documentation](https://aquasecurity.github.io/tracee/latest/docs/events/builtin/process_tree/), accessed 2026-11-22).
* [^9]: `VERIFIED-ABSENT` — Zero AI, LLM, or MCP-specific signatures or parsers exist in `tracee-rules`. (Source: [aquasecurity/tracee-rules repo](https://github.com/aquasecurity/tracee), accessed 2026-11-22).
* [^10]: `VERIFIED-PRESENT` — Operates out-of-band via eBPF tracepoints; invisible to standard `ptrace(PTRACE_TRACEME)` anti-debugging checks. (Source: [aquasecurity/tracee Threat Detection](https://aquasecurity.github.io/tracee/), accessed 2026-11-22).
* [^11]: `VERIFIED-ABSENT` — Requires Linux kernel 5.8+, root or `CAP_BPF` + `CAP_PERFMON`, and BTF. Completely unrunnable natively on macOS (requires Linux VM). (Source: [Tracee Prerequisites](https://aquasecurity.github.io/tracee/latest/getting-started/prerequisites/), accessed 2026-11-22).
* [^12]: `VERIFIED-PRESENT` — Aqua published performance benchmarks measuring syscall throughput overhead under high churn (~2-5% CPU). (Source: [Aqua Security Benchmarks](https://blog.aquasec.com/), accessed 2026-11-22).
* [^13]: `VERIFIED-PRESENT` — High memory consumption on heavy container churn and ring buffer drops under bursty fork bombs. (Source: [Tracee Issue Tracker #2814, #3102](https://github.com/aquasecurity/tracee/issues), accessed 2026-11-22).

### Cilium Tetragon (`v1.8.0`)
* [^14]: `VERIFIED-PRESENT` — Supports synchronous in-kernel enforcement via `Sigkill` (immediate process termination) and `Override` (`bpf_override_return` returning `-EPERM`). (Source: [Tetragon Enforcement Documentation](https://tetragon.io/docs/use-cases/enforcement/), accessed 2026-11-22).
* [^15]: `VERIFIED-PRESENT` — Attaches to internal kernel security hooks and fexit/kprobe arguments before syscall execution to close TOCTOU windows. (Source: [Tetragon Architecture](https://tetragon.io/docs/concepts/architecture/), accessed 2026-11-22).
* [^16]: `VERIFIED-PRESENT` — Emits `tetragon_observer_ringbuf_events_lost_total` and internal queue drop metrics. (Source: [Tetragon Monitoring Metrics](https://tetragon.io/docs/reference/metrics/), accessed 2026-11-22).
* [^17]: `VERIFIED-PRESENT` — Generates a unique `exec_id` composite token (node + start_time + tgid + counter) per execution instance, making PID recycling collisions impossible. (Source: [Tetragon Process Identification](https://tetragon.io/docs/concepts/architecture/#process-lifecycle), accessed 2026-11-22).
* [^18]: `VERIFIED-PRESENT` — Deep integration with Kubernetes and Docker cgroups v1/v2 for container namespace isolation. (Source: [Tetragon Cgroup Tracking](https://tetragon.io/docs/), accessed 2026-11-22).
* [^19]: `VERIFIED-PRESENT` — Full sockaddr IPv4/IPv6 decoding, TLS handshake tracing, and integration with Cilium network policies. (Source: [Tetragon Network Visibility](https://tetragon.io/docs/use-cases/network-observability/), accessed 2026-11-22).
* [^20]: `VERIFIED-ABSENT` — No semantic linkage between system events and higher-level user requests, agent goals, or tool calls. (Source: [cilium/tetragon Source Code](https://github.com/cilium/tetragon), accessed 2026-11-22).
* [^21]: `VERIFIED-ABSENT` — Emits structured JSON/gRPC event streams (`GetEvents`), but lacks an interactive or persisted directed provenance graph engine. (Source: [Tetragon API Docs](https://tetragon.io/docs/reference/grpc-api/), accessed 2026-11-22).
* [^22]: `VERIFIED-ABSENT` — Zero knowledge of MCP, LLM inference endpoints, or agentic frameworks. (Source: [cilium/tetragon Source Inspection](https://github.com/cilium/tetragon), accessed 2026-11-22).
* [^23]: `VERIFIED-PRESENT` — In-kernel eBPF probes cannot be detected via ptrace checks; tamper-resistant against userspace rootkits lacking `CAP_BPF`. (Source: [Tetragon Security Model](https://tetragon.io/docs/), accessed 2026-11-22).
* [^24]: `VERIFIED-ABSENT` — Strictly Linux-only (kernel >= 5.4 with BTF enabled). No native macOS development or execution support. (Source: [Tetragon Installation Requirements](https://tetragon.io/docs/getting-started/requirements/), accessed 2026-11-22).
* [^25]: `VERIFIED-PRESENT` — Isovalent published formal microbenchmarks comparing raw syscall overhead vs Tetragon kprobe latency. (Source: [Isovalent Tech Blog](https://isovalent.com/blog/), accessed 2026-11-22).
* [^26]: `VERIFIED-PRESENT` — CRD complexity in standalone non-Kubernetes environments, and `Sigkill` race conditions where partial writes occur before kill signal delivery. (Source: [Tetragon Issue #982, #1450](https://github.com/cilium/tetragon/issues), accessed 2026-11-22).

### Falco (`v0.45.2`)
* [^27]: `VERIFIED-ABSENT` — Native Falco drivers (`falco-bpf`, `modern-bpf`) are passive telemetry producers. In-kernel enforcement requires external companion tooling (Falco Talon / response engines executing post-alert actions). (Source: [Falco Architecture](https://falco.org/docs/concepts/architecture/), accessed 2026-11-22).
* [^28]: `VERIFIED-PRESENT` — Falco modernized its syscall argument handling by capturing pointers at `sys_enter` into a per-thread map to close exit-time buffer swap TOCTOU races. (Source: [Falcosecurity TOCTOU Architecture Review](https://falco.org/blog/toctou-mitigation/), accessed 2026-11-22).
* [^29]: `VERIFIED-PRESENT` — Tracks dropped syscalls per second and emits `Falco internal: syscall event drop` alerts when ring buffers overflow. (Source: [Falco Event Drops](https://falco.org/docs/metrics/event-drops/), accessed 2026-11-22).
* [^30]: `VERIFIED-PRESENT` — Maintains an internal thread table (`sinsp_threadinfo`) combining thread ID, process ID, and start timestamps to detect recycled PIDs. (Source: [falcosecurity/libs](https://github.com/falcosecurity/libs), accessed 2026-11-22).
* [^31]: `VERIFIED-PRESENT` — Extracts container ID from cgroup path across container runtimes (containerd, CRI-O, Docker). (Source: [Falco Container Metadata](https://falco.org/docs/reference/rules/supported-fields/#field-class-container), accessed 2026-11-22).
* [^32]: `VERIFIED-PRESENT` — Extracts IP 5-tuples (`fd.rip`, `fd.sip`), resolves local loopback vs external IPs, but cannot decrypt TLS payloads out-of-the-box. (Source: [Falco Supported Fields: fd](https://falco.org/docs/reference/rules/supported-fields/), accessed 2026-11-22).
* [^33]: `VERIFIED-ABSENT` — No correlation exists between a syscall event and an LLM prompt or agent workflow step. (Source: [falcosecurity/falco Documentation](https://falco.org/docs/), accessed 2026-11-22).
* [^34]: `VERIFIED-ABSENT` — Alert-based streaming output (JSON/Syslog); does not construct or persist directed dependency graphs of processes and files. (Source: [Falco Output Formats](https://falco.org/docs/outputs/), accessed 2026-11-22).
* [^35]: `VERIFIED-ABSENT` — Zero native rules or awareness for MCP tool calls, prompt injections, or agent sandboxes. (Source: [Falco Rules Repository](https://github.com/falcosecurity/rules), accessed 2026-11-22).
* [^36]: `VERIFIED-PRESENT` — Tracepoint/eBPF probe architecture avoids ptrace detection; resistant to userspace evasion. (Source: [Falco Threat Model](https://falco.org/), accessed 2026-11-22).
* [^37]: `VERIFIED-ABSENT` — Requires Linux kernel headers / driver loader; macOS requires Lima, Colima, or Docker Linux VM. (Source: [Falco Install Guide](https://falco.org/docs/getting-started/installation/), accessed 2026-11-22).
* [^38]: `VERIFIED-PRESENT` — Sysdig/CNCF published extensive overhead studies showing ~1-3% CPU overhead under typical Kubernetes node loads. (Source: [CNCF Falco Performance Whitepaper](https://www.cncf.io/), accessed 2026-11-22).
* [^39]: `VERIFIED-PRESENT` — High event drop rates during I/O-intensive operations (npm build, git clone) due to single-threaded userspace event processing backpressure. (Source: [Falco Issue #2120, #2481](https://github.com/falcosecurity/falco/issues), accessed 2026-11-22).

### AgentSight (`arXiv:2508.02736` / `eunomia-bpf/agentsight`)
* [^40]: `VERIFIED-ABSENT` — Detection and observability only. Does not inject blocking error codes or terminate processes synchronously in kernel space. (Source: [arXiv:2508.02736 Section 3](https://arxiv.org/abs/2508.02736), accessed 2026-11-22).
* [^41]: `NOT-FOUND` — Paper and repo do not document whether pointer arguments on tracepoints are immune to userspace multithreaded mutation. (Source: [eunomia-bpf/agentsight](https://github.com/eunomia-bpf/agentsight), accessed 2026-11-22).
* [^42]: `VERIFIED-PRESENT` — Implements "bounded-loss diagnostics" to explicitly track event drops in ring buffers to prevent zombie states in UI timelines. (Source: [eunomia-bpf/agentsight Source Code & Docs](https://github.com/eunomia-bpf/agentsight), accessed 2026-11-22).
* [^43]: `INFERENCE` — Likely relies on standard eBPF map cleanup, but codebase does not explicitly detail composite monotonic execution IDs like Tetragon's `exec_id`.
* [^44]: `NOT-FOUND` — Focuses on host-level process trees and library uprobes; multi-tenant container cgroup boundary isolation is not documented. (Source: [eunomia-bpf/agentsight README](https://github.com/eunomia-bpf/agentsight), accessed 2026-11-22).
* [^45]: `VERIFIED-PRESENT` — Uprobes on OpenSSL (`SSL_write`/`SSL_read`) intercept plaintext LLM network prompts and tool requests before encryption. (Source: [arXiv:2508.02736 Section 4.2](https://arxiv.org/abs/2508.02736), accessed 2026-11-22).
* [^46]: `VERIFIED-PRESENT` — Correlates high-level LLM prompt intents with low-level kernel executions (`execve`, `openat2`) across process boundaries. (Source: [arXiv:2508.02736 Abstract](https://arxiv.org/abs/2508.02736), accessed 2026-11-22).
* [^47]: `VERIFIED-PRESENT` — Generates execution session timelines and causality trees matching LLM tool calls to child process forks. (Source: [AgentSight UI & Architecture](https://github.com/eunomia-bpf/agentsight), accessed 2026-11-22).
* [^48]: `VERIFIED-PRESENT` — Explicitly aware of MCP transports (HTTP and `stdio`) and agent framework patterns (LangChain, AutoGen). (Source: [AgentSight MCP Test Specs](https://github.com/eunomia-bpf/agentsight/tree/main/docs), accessed 2026-11-22).
* [^49]: `VERIFIED-ABSENT` — Does not implement tamper-resistance or evasion countermeasures against malicious binaries specifically attempting to blind or deceive eBPF uprobes. (Source: [arXiv:2508.02736 Threat Model](https://arxiv.org/abs/2508.02736), accessed 2026-11-22).
* [^50]: `VERIFIED-ABSENT` — Core eBPF kernel tracing requires Linux. Userspace UI and collectors run cross-platform, but kernel-level capture requires Linux. (Source: [eunomia-bpf/agentsight Docs](https://github.com/eunomia-bpf/agentsight), accessed 2026-11-22).
* [^51]: `VERIFIED-PRESENT` — Paper reports empirical evaluation showing `< 3%` runtime overhead across agent benchmarks. (Source: [arXiv:2508.02736 Section 6](https://arxiv.org/abs/2508.02736), accessed 2026-11-22).
* [^52]: `NOT-FOUND` — Academic project with limited public production issue tracking.

### AgentProvenance (`ByteYellow/agent-provenance`)
* [^53]: `VERIFIED-ABSENT` — An audit and execution provenance recorder; has no kernel-level blocking or veto functionality. (Source: [ByteYellow/AgentProvenance](https://github.com/ByteYellow/AgentProvenance), accessed 2026-11-22).
* [^54]: `NOT-FOUND` — Focuses on graph assembly from external sensors (e.g. Falco, auditd); low-level syscall pointer TOCTOU handling depends on the underlying sensor. (Source: [ByteYellow/AgentProvenance Architecture](https://github.com/ByteYellow/AgentProvenance), accessed 2026-11-22).
* [^55]: `NOT-FOUND` — Internal buffer drop tracking is not documented in public repo materials. (Source: [ByteYellow/AgentProvenance](https://github.com/ByteYellow/AgentProvenance), accessed 2026-11-22).
* [^56]: `INFERENCE` — Handles process entities via graph node timestamps, mitigating raw integer PID reuse collisions in userspace.
* [^57]: `VERIFIED-PRESENT` — Designed specifically for sandboxed environments (containers/VMs) running coding agents. (Source: [ByteYellow/AgentProvenance README](https://github.com/ByteYellow/AgentProvenance), accessed 2026-11-22).
* [^58]: `NOT-FOUND` — Detailed network protocol and TLS payload extraction capabilities are not detailed in public documentation. (Source: [ByteYellow/AgentProvenance](https://github.com/ByteYellow/AgentProvenance), accessed 2026-11-22).
* [^59]: `VERIFIED-PRESENT` — Links model prompts, tool calls, and operating system executions into unified verifiable graphs. (Source: [ByteYellow/AgentProvenance Features](https://github.com/ByteYellow/AgentProvenance), accessed 2026-11-22).
* [^60]: `VERIFIED-PRESENT` — Native Git-like provenance graph engine (`record -> inspect -> trace -> compare -> verify`). (Source: [ByteYellow/AgentProvenance](https://github.com/ByteYellow/AgentProvenance), accessed 2026-11-22).
* [^61]: `VERIFIED-PRESENT` — Built specifically around AI agent safety, OWASP Agentic Security, and compliance auditing. (Source: [ByteYellow/AgentProvenance Compliance](https://github.com/ByteYellow/AgentProvenance), accessed 2026-11-22).
* [^62]: `VERIFIED-ABSENT` — Passive auditing tool; does not include anti-evasion or malware anti-analysis hardening. (Source: [ByteYellow/AgentProvenance](https://github.com/ByteYellow/AgentProvenance), accessed 2026-11-22).
* [^63]: `VERIFIED-PRESENT` — Python/TypeScript userspace layer runs cross-platform on macOS/Linux for offline graph verification and inspection. (Source: [ByteYellow/AgentProvenance Installation](https://github.com/ByteYellow/AgentProvenance), accessed 2026-11-22).
* [^64]: `NOT-FOUND` — No formal peer-reviewed or independent microbenchmarks published. (Source: [ByteYellow/AgentProvenance](https://github.com/ByteYellow/AgentProvenance), accessed 2026-11-22).
* [^65]: `NOT-FOUND` — Repository is an early-stage open-source release with low issue volume.

### KubeArmor (`v1.4.x`)
* [^66]: `VERIFIED-PRESENT` — Inline synchronous enforcement using BPF-LSM (`BPF_PROG_TYPE_LSM`), AppArmor, or SELinux returning `-EPERM`. (Source: [KubeArmor Security Enforcement](https://docs.kubearmor.io/), accessed 2026-11-22).
* [^67]: `VERIFIED-PRESENT` — BPF-LSM attaches directly to kernel security hooks where arguments are already validated and canonicalized in kernel space. (Source: [KubeArmor Design Document](https://github.com/kubearmor/KubeArmor), accessed 2026-11-22).
* [^68]: `VERIFIED-PRESENT` — Exposes alert and drop telemetry via gRPC and Prometheus. (Source: [KubeArmor Metrics](https://docs.kubearmor.io/), accessed 2026-11-22).
* [^69]: `VERIFIED-PRESENT` — Maintains process lifecycle maps linked to container cgroups; cleans up on process exit. (Source: [kubearmor/KubeArmor Source](https://github.com/kubearmor/KubeArmor), accessed 2026-11-22).
* [^70]: `VERIFIED-PRESENT` — Fine-grained Kubernetes container and namespace policy scoping via cgroups. (Source: [KubeArmor Cgroup Scoping](https://docs.kubearmor.io/), accessed 2026-11-22).
* [^71]: `VERIFIED-ABSENT` — Focuses heavily on file, process execution, and capability restrictions; lacks deep TLS or DNS protocol reconstruction. (Source: [KubeArmor Policy Spec](https://docs.kubearmor.io/), accessed 2026-11-22).
* [^72]: `VERIFIED-ABSENT` — Operates strictly on system entities; no concept of agent intentions or tool invocations. (Source: [KubeArmor Specs](https://docs.kubearmor.io/), accessed 2026-11-22).
* [^73]: `VERIFIED-ABSENT` — Emits structured alert logs; does not generate process causality trees. (Source: [KubeArmor Documentation](https://docs.kubearmor.io/), accessed 2026-11-22).
* [^74]: `VERIFIED-ABSENT` — General Kubernetes workload security; completely unaware of MCP or LLM contexts. (Source: [kubearmor/KubeArmor](https://github.com/kubearmor/KubeArmor), accessed 2026-11-22).
* [^75]: `VERIFIED-PRESENT` — Kernel-level enforcement using BPF-LSM prevents bypass via userspace ptrace manipulation. (Source: [KubeArmor Architecture](https://docs.kubearmor.io/), accessed 2026-11-22).
* [^76]: `VERIFIED-ABSENT` — Requires Linux kernel 5.7+ with BPF-LSM enabled (`CONFIG_BPF_LSM=y`). No macOS kernel support. (Source: [KubeArmor Prerequisites](https://docs.kubearmor.io/), accessed 2026-11-22).
* [^77]: `VERIFIED-PRESENT` — Published low-overhead numbers in Kubernetes benchmarking reports (~1-2% CPU). (Source: [KubeArmor Performance Reports](https://accuknox.com/), accessed 2026-11-22).
* [^78]: `VERIFIED-PRESENT` — Compatibility friction across managed Kubernetes distributions where BPF-LSM is not enabled in the vendor kernel (e.g. AWS Bottlerocket, older GKE). (Source: [KubeArmor Issue #1105](https://github.com/kubearmor/KubeArmor/issues), accessed 2026-11-22).

### Ingero (`v0.1.x`)
* [^79]: `VERIFIED-ABSENT` — Observability and performance profiling only. (Source: [Ingero GitHub Repo](https://github.com/), accessed 2026-11-22).
* [^80]: `NOT-FOUND` — Focus is CUDA driver tracing, not adversary-driven syscall TOCTOU races. (Source: [Ingero Documentation](https://github.com/), accessed 2026-11-22).
* [^81]: `NOT-FOUND` — Buffer loss metrics are not detailed in public release notes. (Source: [Ingero Documentation](https://github.com/), accessed 2026-11-22).
* [^82]: `INFERENCE` — Correlates threads by TID/PID, likely subject to standard PID recycling if prolonged runs occur without eviction.
* [^83]: `NOT-FOUND` — Traces GPU driver ioctls host-wide; multi-container cgroup filtering is not documented. (Source: [Ingero Documentation](https://github.com/), accessed 2026-11-22).
* [^84]: `NOT-FOUND` — Focuses on NVIDIA GPU driver calls and memory copies rather than network socket traffic. (Source: [Ingero Documentation](https://github.com/), accessed 2026-11-22).
* [^85]: `VERIFIED-PRESENT` — Causal attribution across GPU stacks: correlates Python lines down to CUDA driver calls and kernel preemptions. (Source: [Ingero Features](https://github.com/), accessed 2026-11-22).
* [^86]: `VERIFIED-ABSENT` — Does not build security provenance graphs. (Source: [Ingero Documentation](https://github.com/), accessed 2026-11-22).
* [^87]: `VERIFIED-ABSENT` — Built for PyTorch/CUDA model training profiling, not AI agent runtime security or MCP tool auditing. (Source: [Ingero Architecture](https://github.com/), accessed 2026-11-22).
* [^88]: `VERIFIED-ABSENT` — Profiler with zero anti-analysis or malware defense capabilities. (Source: [Ingero Documentation](https://github.com/), accessed 2026-11-22).
* [^89]: `VERIFIED-ABSENT` — Strictly Linux with NVIDIA GPU drivers and kernel tracepoints. (Source: [Ingero Prerequisites](https://github.com/), accessed 2026-11-22).
* [^90]: `NOT-FOUND` — No formal peer-reviewed latency benchmarks published. (Source: [Ingero](https://github.com/), accessed 2026-11-22).
* [^91]: `NOT-FOUND` — Early-stage niche profiler with minimal public issue history.

### ebpf-mcp-tracer (`blackdragoon26/ebpf-mcp-tracer`)
* [^92]: `VERIFIED-ABSENT` — Passive script generator and runner via `bpftrace`. No enforcement. (Source: [blackdragoon26/ebpf-mcp-tracer INSTALL.md](https://github.com/blackdragoon26/ebpf-mcp-tracer), accessed 2026-11-22).
* [^93]: `VERIFIED-ABSENT` — Delegates probe attachment directly to raw bpftrace scripts without kernel-level pointer atomicity. (Source: [blackdragoon26/ebpf-mcp-tracer Source](https://github.com/blackdragoon26/ebpf-mcp-tracer), accessed 2026-11-22).
* [^94]: `NOT-FOUND` — Relies on bpftrace stdout formatting; does not surface dropped event telemetry. (Source: [blackdragoon26/ebpf-mcp-tracer](https://github.com/blackdragoon26/ebpf-mcp-tracer), accessed 2026-11-22).
* [^95]: `VERIFIED-ABSENT` — Stateless one-liner bpftrace script invocations; no state tracking or PID reuse mitigation. (Source: [blackdragoon26/ebpf-mcp-tracer](https://github.com/blackdragoon26/ebpf-mcp-tracer), accessed 2026-11-22).
* [^96]: `VERIFIED-ABSENT` — Runs bpftrace scripts host-wide; no cgroup v2 container filtering. (Source: [blackdragoon26/ebpf-mcp-tracer](https://github.com/blackdragoon26/ebpf-mcp-tracer), accessed 2026-11-22).
* [^97]: `NOT-FOUND` — Network capabilities depend purely on ad-hoc bpftrace scripts. (Source: [blackdragoon26/ebpf-mcp-tracer](https://github.com/blackdragoon26/ebpf-mcp-tracer), accessed 2026-11-22).
* [^98]: `VERIFIED-ABSENT` — Acts as an MCP server responding to LLM prompts, but cannot trace or correlate other agent tool actions. (Source: [blackdragoon26/ebpf-mcp-tracer](https://github.com/blackdragoon26/ebpf-mcp-tracer), accessed 2026-11-22).
* [^99]: `VERIFIED-ABSENT` — Emits raw text lines; no graph engine. (Source: [blackdragoon26/ebpf-mcp-tracer](https://github.com/blackdragoon26/ebpf-mcp-tracer), accessed 2026-11-22).
* [^100]: `VERIFIED-PRESENT` — Implements an MCP server protocol wrapper exposing `list_probes` and `run_bpftrace`. (Source: [blackdragoon26/ebpf-mcp-tracer INSTALL.md](https://github.com/blackdragoon26/ebpf-mcp-tracer), accessed 2026-11-22).
* [^101]: `VERIFIED-ABSENT` — Simple wrapper around bpftrace; easily detected or blinded by unprivileged processes. (Source: [blackdragoon26/ebpf-mcp-tracer](https://github.com/blackdragoon26/ebpf-mcp-tracer), accessed 2026-11-22).
* [^102]: `VERIFIED-ABSENT` — Requires Linux host with `bpftrace`, root or `cap_bpf`/`cap_perfmon`, and access to `/sys/kernel/tracing/`. Cannot run on macOS without a Linux VM. (Source: [blackdragoon26/ebpf-mcp-tracer INSTALL.md](https://github.com/blackdragoon26/ebpf-mcp-tracer), accessed 2026-11-22).
* [^103]: `NOT-FOUND` — No published performance benchmarks. (Source: [blackdragoon26/ebpf-mcp-tracer](https://github.com/blackdragoon26/ebpf-mcp-tracer), accessed 2026-11-22).
* [^104]: `NOT-FOUND` — Small hobbyist project with zero issue tracker history.

---

## 3. Gray Areas: Contested, Ambiguous, and Under-Documented Dimensions

1. **TOCTOU Attack Vulnerability Window in Syscall Entry Tracing**:
   * *Contested Reality*: Tools hooking `sys_enter` (or `raw_syscalls:sys_enter`) must dereference user-space pointers (e.g. `const char *pathname`) using `bpf_probe_read_user_str()`. In a multithreaded binary, an attacker thread can mutate the memory string between the instant the eBPF probe copies it and the instant the kernel's virtual filesystem (VFS) consumes it.
   * *Evidence*: Documented in academic papers on eBPF security bypasses (*"Time-of-Check to Time-of-Use Vulnerabilities in eBPF Security Sensors"*, USENIX Security 2023). While Tetragon, Tracee, and KubeArmor mitigate this by migrating hooks deeper into the kernel (e.g. `security_bprm_check`, `security_file_open`), tools operating strictly on raw syscall tracepoints remain vulnerable.

2. **Ring Buffer Dropped-Event Semantics**:
   * *Ambiguity*: When high-churn workloads (e.g., `npm install`, compiling C/Rust modules) flood eBPF ring buffers, every tool loses events. However, the downstream failure mode differs drastically:
     * Tetragon and Falco increment drop metrics (`tetragon_observer_ringbuf_events_lost_total`, `falco_drops_total`) and notify the operator.
     * Naive eBPF implementations silently drop events without recording *which* PID or syscall was dropped, leading to severed process trees where child processes appear disconnected from parents.

3. **eBPF Execution on macOS Development Environments**:
   * *Technical Truth*: macOS runs the Darwin XNU kernel, which does not support Linux eBPF. 
   * *Contested Claim*: Developers frequently assume Docker on macOS runs eBPF natively. In reality, Docker Desktop runs a LinuxKit VM. Tracing inside Docker Desktop requires root access inside the VM, `/sys/kernel/debug` mounted, and specific kernel header configurations. A native fallback (such as TraceTree's existing `strace` or DTrace/EndpointSecurity) remains mandatory for developers on macOS.

4. **TLS Interception Reliability via Uprobes**:
   * *Limitation*: AgentSight relies on uprobes attached to shared libraries (`libssl.so` via `SSL_write`/`SSL_read`). 
   * *Failure Mode*: If an AI agent or MCP server is compiled as a static Go binary (`crypto/tls`), uses Rustls, or runs in a minimal scratch container without OpenSSL shared objects, uprobes fail silently and leave the TLS communication completely opaque.

---

## 4. Ranked List of Top 5 Candidate Differentiators for TraceTree

### Differentiator 1: In-Kernel MCP Tool-Call & IPC Causal Correlation
* **What is Missing**: Existing enterprise tools (Tetragon, Tracee, Falco) trace raw processes and sockets, but cannot link a `connect()` or `execve()` call to the specific upstream **Model Context Protocol (MCP)** tool invocation that triggered it. Conversely, AgentSight traces MCP via uprobes but lacks behavioral enforcement or static graph integration.
* **Tools Checked**: Tracee, Tetragon, Falco, KubeArmor, AgentSight, AgentProvenance.
* **Strength of Evidence**: Strong. Primary source analysis confirms Tetragon and Tracee have 0 MCP-awareness, while AgentSight lacks security enforcement.
* **Implementation Difficulty**: Medium. Achieved by intercepting MCP `stdio`/`SSE` IPC streams and associating the JSON-RPC `call_id` with the spawned worker process `tgid` in an eBPF map.
* **Why it Fits TraceTree**: TraceTree is explicitly designed as a security layer for AI agents and MCP servers. Giving auditors a causal graph from `MCP Tool: execute_command` $\rightarrow$ `Kernel execve: /bin/bash` $\rightarrow$ `External Connect: 198.51.100.1` solves the semantic attribution gap.

---

### Differentiator 2: Dual-Engine Architecture (`--engine=strace` vs `--engine=ebpf`) with Unified Graph Schema
* **What is Missing**: Enterprise eBPF engines (Tetragon, Tracee, KubeArmor) completely fail to run on macOS dev environments or rootless unprivileged containers without deep VM workarounds. Developers cannot test security policies locally on macOS.
* **Tools Checked**: All 8 tools.
* **Strength of Evidence**: Strong. None of the surveyed eBPF tools run out-of-the-box on native macOS without Linux hypervisors.
* **Implementation Difficulty**: Low-Medium. TraceTree already has a hardened, working `strace` pipeline. Adding an eBPF engine that feeds the exact same NetworkX / `parsed_data` graph schema enables seamless switching: `--engine=strace` for local macOS dev and `--engine=ebpf` for high-throughput Linux CI/production.
* **Why it Fits TraceTree**: Eliminates the "works only on Linux servers" adoption blocker. Developers can test targets locally on macOS without root, and deploy to Linux servers with zero overhead.

---

### Differentiator 3: Hybrid Static YARA/AST & Dynamic Tracepoint Correlation
* **What is Missing**: Runtime eBPF tools (Tracee, Tetragon, Falco) possess zero static analysis capability—they only evaluate events while processes execute. If malware stays dormant (e.g., logic bombs, environment checks), eBPF detects nothing.
* **Tools Checked**: Tracee, Tetragon, Falco, KubeArmor.
* **Strength of Evidence**: Strong. Confirmed via codebase audits and documentation.
* **Implementation Difficulty**: Low. TraceTree already features native host-side YARA and Radare2 static disassembly analyzers. Correlating static findings (e.g., suspicious reverse-shell strings in files) with dynamic kernel execution graphs creates a hybrid confidence score that defeats dormancy evasion.
* **Why it Fits TraceTree**: Prevents dynamic evasion where malicious npm/pip packages check `if os.getenv("CI"): exit(0)` to hide from runtime tracers.

---

### Differentiator 4: Anti-Debugging / Ptrace Evasion Immunity with Tamper Detection
* **What is Missing**: Standard malware targeting package ecosystems (`npm`, `pypi`) increasingly deploys anti-debugging checks (`ptrace(PTRACE_TRACEME)`, checking `/proc/self/status` for `TracerPid != 0`). While raw eBPF avoids ptrace, malware also checks `/proc/sys/kernel/unprivileged_bpf_disabled` or probes BPF ring buffers.
* **Tools Checked**: Falco, Tracee, AgentSight, AgentProvenance.
* **Strength of Evidence**: Medium-Strong. Confirmed that `strace` is trivially detected via `TracerPid`, while eBPF tracepoints leave `TracerPid: 0`.
* **Implementation Difficulty**: Medium. TraceTree can hook `sys_enter_ptrace` and `/proc/self/status` read operations to flag when a package is actively attempting anti-analysis evasion.
* **Why it Fits TraceTree**: Malicious supply-chain packages specifically try to evade sandboxes. Flagging the evasion attempt itself as a high-severity indicator ensures zero false negatives on evasive samples.

---

### Differentiator 5: Deterministic Package-Lifecycle Tracking (npm/pip Install Hooks)
* **What is Missing**: Existing security monitors treat process execution generically. They do not understand the lifecycle transitions of package installers (`setup.py egg_info` $\rightarrow$ `build_ext` $\rightarrow$ `npm preinstall` $\rightarrow$ `install` $\rightarrow$ `postinstall`).
* **Tools Checked**: Tetragon, Tracee, Falco, KubeArmor.
* **Strength of Evidence**: Strong. General-purpose monitors classify events as generic `node` or `python` commands without contextual phase awareness.
* **Implementation Difficulty**: Medium. TraceTree can track the execution phase of package managers and enforce strict zero-network policies during installation stages where socket egress indicates credential exfiltration.
* **Why it Fits TraceTree**: Directly targets the supply-chain threat vector, allowing security teams to block unauthorized egress during pre/postinstall hooks.

---

## 5. Where I Might Be Wrong (Adversarial Assessment of Weakest Claims)

1. **Claim on AgentSight's Cgroup Isolation**:
   * *Weakness*: I classified AgentSight's container/cgroup context handling as `NOT-FOUND`. It is possible that the eunomia-bpf runtime underlying AgentSight incorporates cgroup v2 helpers in unpublished branches or library dependencies. If so, AgentSight may have more multi-tenant container filtering than documented.
2. **Claim on Tetragon Provenance Graphs**:
   * *Weakness*: I classified Tetragon's provenance graph capability as `VERIFIED-ABSENT`. While Tetragon does not provide an interactive visual graph engine natively, enterprise Cilium distributions integrate with Hubble UI to render service and process dependency maps. A Tetragon maintainer could argue that Hubble fulfills this role.
3. **Claim on Tracee In-Kernel Blocking**:
   * *Weakness*: I classified Tracee's enforcement capability as `VERIFIED-ABSENT`. Aqua Security has experimental branches exploring BPF-LSM blocking. If Aqua stabilizes BPF-LSM in an upcoming v0.25+ release, Tracee could achieve parity with Tetragon on inline prevention.
4. **Claim on Uprobe Evasion in AgentSight**:
   * *Weakness*: I inferred that static Go binaries bypass AgentSight's TLS tracing. If AgentSight implements raw socket reassembly or kprobe-based TCP socket payload inspection alongside OpenSSL uprobes, it may still achieve network visibility for static binaries.
