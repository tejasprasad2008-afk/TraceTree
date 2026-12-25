# TraceTree

<p align="center">
  <img src="docs/assets/banner.png" alt="TraceTree Banner" width="100%" />
</p>

<p align="center">
  <a href="https://www.bestpractices.dev/projects/16985">
    <img src="https://www.bestpractices.dev/projects/16985/baseline" alt="OpenSSF Baseline" />
  </a>
  <a href="https://github.com/tejasprasad2008-afk/TraceTree/actions/workflows/ci.yml">
    <img src="https://github.com/tejasprasad2008-afk/TraceTree/actions/workflows/ci.yml/badge.svg" alt="CI" />
  </a>
</p>

**TraceTree** (`cascade-analyze`) is a runtime behavioral sandbox for auditing untrusted **MCP servers**, **PyPI/npm packages**, and binaries before trusting them. It runs targets inside an isolated Docker container, traces syscalls via `strace` or an experimental Linux eBPF ring-buffer engine, builds a process/file/network graph, and emits a three-state verdict (`CLEAN`, `NEEDS_REVIEW`, `MALICIOUS`) plus a JSON/SARIF behavior receipt.

## How It Works

```text
Target (pip / npm / MCP / binary)
  └─> Docker Sandbox (strace or CO-RE eBPF ringbuf)
        └─> Process, File & Network Graph (NetworkX + YARA + Temporal Rules)
              └─> Verdict (CLEAN=0, NEEDS_REVIEW=2, MALICIOUS=1) + JSON/SARIF Receipt
```

- **Supply-chain & install-time tracing:** Catches credential reads (`~/.ssh`, `~/.aws`, `.env`, `/etc/shadow`), persistence writes, and outbound C2 connections during package install or execution.
- **MCP server auditing:** Connects over `stdio` or HTTP/SSE, probes discovered tools with synthetic and adversarial inputs, and correlates syscalls with tool calls.
- **Behavior Receipt Export:** Summarizes target hashes, sandbox policy, observed behavior, and verdict without leaking raw syscall logs (see [`docs/behavior-receipt-export.md`](docs/behavior-receipt-export.md)).

## Quick Start

### Prerequisites
- Python 3.9+
- Docker (required for sandbox scans)
- Node.js 18+ and npm (optional, for the local Workbench dashboard)

### Install
```bash
git clone --depth 1 https://github.com/tejasprasad2008-afk/TraceTree.git
cd TraceTree
./bootstrap.sh
source .venv/bin/activate
```

### Run
```bash
# Scan a PyPI or npm package
cascade-analyze requests
cascade-analyze package.json

# Audit an MCP server (stdio or HTTP/SSE)
cascade-analyze mcp --npm @modelcontextprotocol/server-filesystem

# Run with experimental Linux eBPF capture (requires built loader & CAP_BPF)
cascade-analyze requests --engine ebpf --loader-path tracetree-loader

# Launch the local Workbench UI
cascade-analyze dashboard
```

Other entrypoints: `cascade-watch <repo>` (background repo watcher), `cascade-check <file>`, `cascade-install-hook`, `cascade-audit <target>` (macOS privacy verifier), and `cascade-train`.

## Status & Known Limitations

- **eBPF platform support:** Validated on Linux `aarch64` (Docker + cgroup v2 + BPF LSM); `x86_64` is untested (see [`ebpf/README.md`](ebpf/README.md)).
- **Experimental verdicts:** `CLEAN` / `NEEDS_REVIEW` / `MALICIOUS` rules and the Random Forest score are experimental; internal testing sees ~35% `NEEDS_REVIEW` on benign scripts.
- **Exec-capture race:** Empty `filename` or `argv` on `sys_enter_execve` user-memory reads is a known race condition, partly mitigated by `NEEDS_REVIEW` rules.
- **Evasion & OS scope:** `strace` tracing runs inside Linux Docker containers and can be detected via `TracerPid` / `ptrace`; native macOS/Windows syscalls are not traced directly.
- **Local session history:** Session logs (including `runtime.log`) are stored unredacted on disk—do not share raw log directories.

## Repository Structure

```text
TraceTree/
├── api/            # FastAPI REST & WebSocket backend
├── cli.py          # Typer CLI entrypoints
├── ebpf/           # CO-RE eBPF probes (tracetree.bpf.c), ABI (events.h), loader.c
├── frontend/       # Next.js / Tailwind Workbench UI
├── graph/          # NetworkX behavioral cascade graph builder
├── mcp/            # MCP sandbox, client fuzzer, feature extractor, classifier
├── ml/             # Random Forest & Isolation Forest anomaly detection
├── monitor/        # strace/eBPF parsers, YARA, signatures, timeline, SARIF & receipts
├── sandbox/        # Dockerfiles and isolated container runners
├── tests/          # Unit, eBPF schema/overflow, and E2E tests
└── watcher/        # SessionWatcher background monitor
```

## Contributing

Issues and PRs are welcome—check the [open issues](https://github.com/tejasprasad2008-afk/TraceTree/issues) (including `good first issue` and `ebpf` tasks). Please keep new features decoupled from core modules and run `pytest tests/unit/` before opening a PR.

### Contributors

<table>
  <tr>
    <td align="center">
      <a href="https://github.com/blazze-dev">
        <img src="https://github.com/blazze-dev.png?size=100" width="72" alt="blazze-dev" /><br />
        <sub><b>blazze-dev</b></sub>
      </a><br />
      <sub>Remote Repo Clone (#105)</sub>
    </td>
    <td align="center">
      <a href="https://github.com/dantebo3010">
        <img src="https://github.com/dantebo3010.png?size=100" width="72" alt="dantebo3010" /><br />
        <sub><b>dantebo3010</b></sub>
      </a><br />
      <sub>CI Workflow (#102)</sub>
    </td>
    <td align="center">
      <a href="https://github.com/oijiqsoji">
        <img src="https://github.com/oijiqsoji.png?size=100" width="72" alt="oijiqsoji" /><br />
        <sub><b>oijiqsoji</b></sub>
      </a><br />
      <sub>MCP Server Tests (#103)</sub>
    </td>
    <td align="center">
      <a href="https://github.com/caioribeiroclw-pixel">
        <img src="https://github.com/caioribeiroclw-pixel.png?size=100" width="72" alt="caioribeiroclw-pixel" /><br />
        <sub><b>caioribeiroclw-pixel</b></sub>
      </a><br />
      <sub>Behavior Receipt Spec (#49)</sub>
    </td>
  </tr>
</table>

## License

Licensed under the [Business Source License 1.1](LICENSE) (BSL 1.1)—free for non-production, evaluation, and development use; automatically converts to **Apache License 2.0** on September 16, 2029.
