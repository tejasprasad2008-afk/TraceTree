import os
import sys
import socket
import shutil
import subprocess
import re
from pathlib import Path

# Add project root directory to sys.path so modules like orchestrator are always importable
project_root = str(Path(__file__).parent.absolute())
if project_root not in sys.path:
    sys.path.insert(0, project_root)

# Dynamically adjust PATH to prioritize typical macOS/Linux binary directories (e.g. Homebrew)
for _p in ["/opt/homebrew/bin", "/usr/local/bin"]:
    if _p not in os.environ.get("PATH", "").split(os.pathsep):
        os.environ["PATH"] = f"{_p}{os.pathsep}{os.environ.get('PATH', '')}"

import time
import typer
import platform
from typing import Annotated, Tuple, Optional, Dict, Any
from pathlib import Path
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.tree import Tree
from rich.text import Text
from rich.align import Align

try:
    import docker
except ImportError:
    docker = None


def _is_port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    """Check whether a TCP port is already bound on the given host."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex((host, port)) == 0

from rich.columns import Columns
from rich.layout import Layout
from rich.style import Style
from sandbox.sandbox import run_sandbox

app = typer.Typer(name="twig", help="TraceTree Security Analyzer")
console = Console()

def print_panel_with_trim(console_obj, content: str, title: str, border_style: str, max_lines: int = 10):
    lines = content.splitlines()
    if len(lines) <= max_lines:
        console_obj.print(Panel(content, title=title, border_style=border_style, expand=False))
        return

    trimmed_content = "\n".join(lines[:max_lines]) + "\n\n[dim]... Output trimmed ...[/dim]"
    console_obj.print(Panel(trimmed_content, title=title, border_style=border_style, expand=False))

    if sys.stdin.isatty():
        try:
            ch = ""
            console_obj.print("[dim]Press Ctrl+O to view full output, or any other key to continue...[/dim]", end="\r")
            try:
                import termios, tty
                fd = sys.stdin.fileno()
                old_settings = termios.tcgetattr(fd)
                try:
                    tty.setraw(sys.stdin.fileno())
                    ch = sys.stdin.read(1)
                except Exception:
                    ch = ""
                finally:
                    termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
            except ImportError:
                try:
                    import msvcrt
                    ch = msvcrt.getch().decode("utf-8", errors="ignore")
                except Exception:
                    ch = ""

            # Clear the hint line cleanly across both Windows and Unix terminals
            sys.stdout.write("\r" + " " * 75 + "\r")
            sys.stdout.flush()

            if ch == '\x0f':  # Ctrl+O
                with console_obj.pager():
                    console_obj.print(Panel(content, title=title, border_style=border_style, expand=False))
        except Exception:
            pass

BANNER_ASCII = """
████████╗██████╗  █████╗  ██████╗███████╗████████╗██████╗ ███████╗███████╗
╚══██╔══╝██╔══██╗██╔══██╗██╔════╝██╔════╝╚══██╔══╝██╔══██╗██╔════╝██╔════╝
   ██║   ██████╔╝███████║██║     █████╗     ██║   ██████╔╝█████╗  █████╗  
   ██║   ██╔══██╗██╔══██║██║     ██╔══╝     ██║   ██╔══██╗██╔══╝  ██╔══╝  
   ██║   ██║  ██║██║  ██║╚██████╗███████╗   ██║   ██║  ██║███████╗███████╗
   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚══════╝╚══════╝
"""

def show_welcome():
    # Peach to Yellow Gradient effect (manual gradient since text is per-line)
    lines = BANNER_ASCII.strip("\n").split("\n")
    colors = ["#FF9966", "#FFAA55", "#FFBB44", "#FFCC44", "#FFDD33", "#FFEE22"]
    
    styled_banner = Text()
    for i, line in enumerate(lines):
        color = colors[min(i, len(colors)-1)]
        styled_banner.append(line + "\n", style=f"bold {color}")

    console.print("\n")
    console.print(Align.center(styled_banner))
    console.print(Align.center(Text("Runtime behavioral analysis. No installs go unwatched.", style="italic dim #FFCC44")))
    console.print("\n")

    tips = Tree("[bold #FF9966]Getting Started[/]")
    tips.add("[bold cyan]Analyze a pip package:[/] twig analyze <package> --type pip")
    tips.add("[bold green]Analyze an npm package:[/] twig analyze <package> --type npm")
    tips.add("[bold blue]Analyze a DMG or EXE:[/]   twig analyze <file.dmg> --type dmg")
    tips.add("[bold yellow]Bulk scan files:[/]      twig analyze requirements.txt --type bulk")
    tips.add("[bold magenta]Watch a repo live:[/]    twig watch ./my-repo")
    tips.add("[bold red]Quick scan a file:[/]      twig scan setup.py")

    console.print(Align.center(Panel(
        tips,
        border_style="#FF9966",
        padding=(1, 4),
        title="[bold #FFCC44]TraceTree Quick Start[/]",
        expand=False
    )))
    console.print("\n")

@app.callback(invoke_without_command=True)
def main(ctx: typer.Context):
    if ctx.invoked_subcommand is None:
        show_welcome()

def check_docker_preflight():
    """Check if Docker is installed and running before starting analysis."""
    if docker is None:
        console.print(Panel(
            "[bold red]Docker SDK is not installed.[/]\n"
            "Please run: [bold cyan]pip install docker[/]\n\n"
            "[bold yellow]Quick Start:[/] Run [bold green]twig analyze <target>[/]",
            title="[bold yellow]Preflight Check Failed[/]",
            border_style="red"
        ))
        sys.stdout.flush()
        sys.stderr.flush()
        sys.exit(1)
        
    try:
        client = docker.from_env()
        client.ping()
    except Exception:
        sys_os = platform.system().lower()
        if sys_os == "darwin":
            install_cmd = "[bold cyan]brew install --cask docker[/]"
            launch_cmd = "open /Applications/Docker.app"
        elif sys_os == "windows":
            install_cmd = "Download Docker Desktop from [blue]https://docker.com/products/docker-desktop[/]"
            launch_cmd = "Start Docker Desktop from the Start menu"
        else:
            install_cmd = "[bold cyan]sudo apt-get install docker-ce docker-ce-cli containerd.io[/]"
            launch_cmd = "[bold cyan]sudo systemctl start docker[/]"
            
        console.print(Panel(
            "[bold red]Docker is not currently running or is unreachable.[/]\n\n"
            f"[bold]To install Docker on your OS (macOS/Linux/Windows):[/]\n{install_cmd}\n\n"
            "[bold]If already installed, please start the Docker daemon:[/]\n"
            f"{launch_cmd}",
            title="[bold yellow]Docker Preflight Error[/]",
            border_style="red",
            expand=False
        ))
        sys.stdout.flush()
        sys.stderr.flush()
        sys.exit(1)

def determine_target_type(target: str) -> str:
    path = Path(target)
    if path.is_file():
        ext = path.suffix.lower()
        if ext == ".dmg":
            return "dmg"
        elif ext in (".exe", ".msi"):
            return "exe"
        elif ext == ".json" and path.name == "package.json":
            return "bulk-npm"
        elif ext == ".txt" and path.name == "requirements.txt":
            return "bulk-pip"
        elif ext == ".zip" and not target.endswith(".whl"):
            # .zip files that are not Python wheels are treated as malware sample archives
            # (e.g. MalwareBazaar downloads). Route to zip-malware sandbox.
            return "zip-malware"
        elif ext == ".whl":
            return "pip"
    return "pip"


def _extract_resource_data(log_path: str) -> dict:
    """Extract resource monitoring data from strace log comments."""
    import json as _json
    try:
        content = Path(log_path).read_text(errors="replace")
        for line in content.splitlines():
            if line.startswith("# TRACE_TREE_RESOURCE_DATA:"):
                json_str = line.split(":", 1)[1].strip()
                return _json.loads(json_str)
    except Exception:
        pass
    return {}

def recursive_build_tree(tree_node: Tree, graph_json: dict, current_node_id: str):
    """Recursively walks the generated graph JSON to build the Rich Tree UI."""
    edges = [e for e in graph_json.get("edges", []) if e["data"]["source"] == current_node_id]
    
    # Resolve targets and their node types
    resolved_edges = []
    for edge in edges:
        target_id = edge["data"]["target"]
        target_node = next((n for n in graph_json.get("nodes", []) if n["data"]["id"] == target_id), None)
        if target_node:
            resolved_edges.append((edge, target_node))
            
    # Group by node type
    processes = []
    networks = []
    files = []
    others = []
    
    for edge, node in resolved_edges:
        ntype = node["data"].get("type")
        if ntype in ("process", "runtime_init"):
            processes.append((edge, node))
        elif ntype == "network":
            networks.append((edge, node))
        elif ntype == "file":
            files.append((edge, node))
        else:
            others.append((edge, node))
            
    # 1. Process processes first (structural, show all, recursively walk)
    for edge, node in processes:
        label = edge["data"]["label"]
        node_label = node["data"]["label"]
        branch_text = f"[bold magenta]{node_label}[/] [dim]({label})[/]"
        child_branch = tree_node.add(branch_text)
        recursive_build_tree(child_branch, graph_json, node["data"]["id"])
        
    # 2. Process networks (limit to 5)
    max_network = 5
    for edge, node in networks[:max_network]:
        label = edge["data"]["label"]
        node_label = node["data"]["label"]
        branch_text = f"[bold red]{node_label}[/] [dim red]({label})[/]"
        tree_node.add(branch_text)
    if len(networks) > max_network:
        tree_node.add(f"[dim red]... and {len(networks) - max_network} more network connections[/]")
        
    # 3. Process files (limit to 5)
    max_file = 5
    for edge, node in files[:max_file]:
        label = edge["data"]["label"]
        node_label = node["data"]["label"]
        branch_text = f"[white]{node_label}[/] [dim white]({label})[/]"
        tree_node.add(branch_text)
    if len(files) > max_file:
        tree_node.add(f"[dim white]... and {len(files) - max_file} more file accesses[/]")
        
    # 4. Process other nodes (limit to 5)
    max_other = 5
    for edge, node in others[:max_other]:
        label = edge["data"]["label"]
        node_label = node["data"]["label"]
        branch_text = f"{node_label} ({label})"
        tree_node.add(branch_text)
    if len(others) > max_other:
        tree_node.add(f"[dim]... and {len(others) - max_other} other events[/]")


def build_cascade_tree(target: str, target_type: str, graph_json: dict) -> Tree:
    if target_type == "pip":
        root_text = f"[bold magenta]pip install {target}[/]"
    else:
        root_text = f"[bold white]Analyzing {target}[/]"

    tree = Tree(root_text)
    
    # We find root processes (those with no incoming clone/fork/execve edges)
    all_targets = set(e["data"]["target"] for e in graph_json.get("edges", []))
    roots = [
        n for n in graph_json.get("nodes", [])
        if n["data"].get("type") in ("process", "runtime_init") and n["data"]["id"] not in all_targets
    ]
    
    if not roots and graph_json.get("nodes"):
        roots = [
            n for n in graph_json.get("nodes", [])
            if n["data"].get("type") in ("process", "runtime_init")
        ]
        
    for root_node in roots:
        root_id = root_node["data"]["id"]
        label = root_node["data"]["label"]
        
        branch = tree.add(f"[bold magenta]{label}[/] [dim](root)[/]")
        recursive_build_tree(branch, graph_json, root_id)

    if not graph_json.get("nodes"):
        tree.add("[dim italic]No execution graph constructed (Log empty or analysis failed)[/]")
        
    return tree

def _purge_stale_quarantine(max_age_days: int = 7) -> None:
    """Delete quarantine session dirs older than max_age_days.

    Runs silently at CLI startup — quarantine holds live malware binaries and
    must not accumulate indefinitely. 7-day default suits single-user local use.
    Users who need longer retention can set TRACETREE_QUARANTINE_TTL_DAYS env var.
    """
    import shutil as _shutil
    import time as _time
    ttl = int(os.environ.get("TRACETREE_QUARANTINE_TTL_DAYS", max_age_days))
    quarantine_root = Path.cwd() / ".tracetree" / "quarantine"
    if not quarantine_root.is_dir():
        return
    cutoff = _time.time() - ttl * 86400
    for entry in quarantine_root.iterdir():
        if entry.is_dir() and entry.stat().st_mtime < cutoff:
            try:
                _shutil.rmtree(entry)
                console.print(f"[dim]Purged stale quarantine entry: {entry.name} (>{ttl}d old)[/]")
            except Exception as _e:
                console.print(f"[dim yellow]Quarantine purge failed for {entry.name}: {_e}[/]")


def perform_analysis(target: str, target_type: str, progress, console, workspace_root: str = None, controlled_network: bool = False, engine: str = "strace", loader_path: str = "tracetree-loader") -> Tuple[bool, float, dict, dict, list, list, list, dict, Optional[str]]:
    """Helper to run the full sandbox → parse → graph → ML pipeline for a single target.

    Returns:
        (is_malicious, confidence, graph_data, parsed_data, signature_matches, temporal_patterns, yara_matches, ngram_data, log_path)
    """
    _purge_stale_quarantine()
    from sandbox.sandbox import run_sandbox, EbpfLoaderError, EbpfUnavailable
    from monitor.parser import parse_strace_log
    from monitor.signatures import load_signatures, match_signatures
    from monitor.timeline import detect_temporal_patterns
    from monitor.yara import scan_with_yara
    from monitor.ngrams import extract_ngrams, extract_ngrams_from_events, detect_suspicious_ngrams
    from graph.builder import build_cascade_graph
    from ml.detector import detect_anomaly

    log_path = None
    parsed_data = None
    graph_data = None
    is_malicious = False
    confidence = 0.0
    signature_matches: list = []
    temporal_patterns: list = []
    yara_matches: list = []
    ngram_data: dict = {}

    task1 = progress.add_task(f"[yellow]Sandboxing {target} ({target_type}) [{engine}]...", total=None)
    if engine == "ebpf":
        try:
            sandbox_res = run_sandbox(target, target_type, workspace_root=workspace_root, controlled_network=controlled_network, engine="ebpf", loader_path=loader_path)
        except (EbpfUnavailable, EbpfLoaderError) as e:
            progress.update(task1, description=f"[bold red]✖[/] [dim]eBPF sandbox failed for {target}: {e}[/]")
            return False, 0.0, {}, {}, [], [], [], {}, None
        if isinstance(sandbox_res, tuple):
            log_path, parsed_data = sandbox_res
        else:
            log_path = sandbox_res
            parsed_data = None
        container_failed_empty = (
            isinstance(parsed_data, dict)
            and parsed_data.get("stats", {}).get("container_exit_code") is not None
            and not parsed_data.get("events")
        )
        if container_failed_empty or (not parsed_data and (not log_path or not Path(log_path).exists())):
            progress.update(task1, description=f"[bold red]✖[/] [dim]Sandbox failed for {target}.[/]")
            return False, 0.0, {}, parsed_data or {}, [], [], [], {}, log_path
        progress.update(task1, description=f"[bold green]✔[/] [dim]eBPF monitoring complete: {target}[/]")
    else:
        log_path = run_sandbox(target, target_type, workspace_root=workspace_root, controlled_network=controlled_network, engine="strace")
        if log_path and Path(log_path).exists():
            progress.update(task1, description=f"[bold green]✔[/] [dim]Sandbox complete: {Path(log_path).name}[/]")
        else:
            progress.update(task1, description=f"[bold red]✖[/] [dim]Sandbox failed for {target}.[/]")
            return False, 0.0, {}, {}, [], [], [], {}, log_path

        task2 = progress.add_task(f"[yellow]Parsing {target}...", total=None)
        try:
            parsed_data = parse_strace_log(log_path)
            progress.update(task2, description=f"[bold green]✔[/] [dim]Parsed {len(parsed_data.get('events', []))} events[/]")

            # Extract resource data from log comments
            resource_data = _extract_resource_data(log_path)
            if resource_data:
                parsed_data.setdefault("stats", {}).update(resource_data)
        except Exception as e:
            progress.update(task2, description=f"[bold red]✖[/] [dim]Parser failed: {e}[/]")
            return False, 0.0, {}, {}, [], [], [], {}, log_path

    # ── Signature matching (best-effort, doesn't block on failure) ──
    try:
        sigs = load_signatures()
        if sigs:
            signature_matches = match_signatures(parsed_data, sigs)
            if signature_matches:
                console.print(f"[dim italic]  🎯 {len(signature_matches)} behavioral signature(s) matched[/]")
    except Exception as e:
        console.print(f"[dim]  Signature matching skipped: {e}[/]")

    # ── Temporal pattern detection (best-effort) ──
    try:
        if parsed_data.get("has_timestamps"):
            temporal_patterns = detect_temporal_patterns(parsed_data)
            if temporal_patterns:
                console.print(f"[dim italic]  ⏱️  {len(temporal_patterns)} temporal pattern(s) detected[/]")
    except Exception as e:
        console.print(f"[dim]  Temporal analysis skipped: {e}[/]")

    # ── YARA rule scanning (best-effort) ──
    try:
        # If sandbox quarantined extracted binaries, scan them alongside the log.
        _qdir_sidecar = Path(log_path).with_suffix(".qdir") if log_path else None
        _quarantine_dir = _qdir_sidecar.read_text(encoding="utf-8").strip() if _qdir_sidecar and _qdir_sidecar.exists() else None
        yara_matches = scan_with_yara(
            log_path=None if engine == "ebpf" else log_path,
            package_dir=_quarantine_dir,
        )
        if yara_matches:
            console.print(f"[dim italic]  🔍 {len(yara_matches)} YARA rule(s) matched[/]")
    except Exception as e:
        console.print(f"[dim]  YARA scanning skipped: {e}[/]")

    # ── Syscall N-gram Fingerprinting (best-effort) ──
    try:
        if engine == "ebpf":
            ngram_data = extract_ngrams_from_events(parsed_data.get("events", []), n=3)
        else:
            ngram_data = extract_ngrams(log_path, n=3)
        suspicious_ng = detect_suspicious_ngrams(ngram_data)
        if suspicious_ng:
            console.print(f"[dim italic]  🧬 {len(suspicious_ng)} suspicious n-gram pattern(s) detected[/]")
            # Inject into parsed_data stats for downstream use
            parsed_data.setdefault("stats", {})["suspicious_ngram_count"] = len(suspicious_ng)
            parsed_data.setdefault("stats", {})["ngram_fingerprint"] = ngram_data.get("fingerprint", "")
    except Exception as e:
        console.print(f"[dim]  N-gram fingerprinting skipped: {e}[/]")

    # Inject temporal pattern count into graph stats for the ML detector
    if parsed_data and "stats" not in parsed_data:
        parsed_data["stats"] = {}
    if parsed_data:
        parsed_data.setdefault("stats", {})["temporal_pattern_count"] = len(temporal_patterns)

    task3 = progress.add_task(f"[yellow]Graphing {target}...", total=None)
    try:
        graph_data = build_cascade_graph(parsed_data, signature_matches)
        progress.update(task3, description=f"[bold green]✔[/] [dim]Graph mapped[/]")
    except Exception as e:
        progress.update(task3, description=f"[bold red]✖[/] [dim]Graph failed: {e}[/]")
        return False, 0.0, {}, parsed_data, signature_matches, temporal_patterns, yara_matches, ngram_data, log_path

    task4 = progress.add_task(f"[yellow]Detecting {target}...", total=None)
    try:
        if engine == "ebpf":
            from ml.detector import detect_anomaly
            from monitor.verdict import decide
            is_mal, anom_conf = detect_anomaly(graph_data, parsed_data)
            rf_p = anom_conf.ml_probability if hasattr(anom_conf, "ml_probability") else (float(anom_conf[1]) if isinstance(anom_conf, (tuple, list)) and len(anom_conf) > 1 and isinstance(anom_conf[1], (int, float)) else (float(anom_conf) if isinstance(anom_conf, (int, float)) else None))
            verdict_obj = decide(parsed_data, graph_data.get("stats") if graph_data else {}, rf_probability=rf_p)
            is_malicious = verdict_obj.is_malicious
            confidence = verdict_obj
        else:
            # strace path unchanged
            is_malicious, confidence = detect_anomaly(graph_data, parsed_data)
        progress.update(task4, description="[bold green]✔[/] [dim]Detection complete[/]")
    except Exception as e:
        progress.update(task4, description=f"[bold red]✖[/] [dim]ML failed: {e}[/]")
        from ml.detector import AnomalyVerdict
        is_malicious, confidence = False, AnomalyVerdict(False, 0.0, None, [f"ML detection failed: {e}"])

    # Fuse deterministic static detection into primary verdict
    critical_yara = [m for m in yara_matches if m.get("severity") in ("critical", "high")]
    if critical_yara:
        is_malicious = True
        current_risk = confidence.risk_score if hasattr(confidence, "risk_score") else float(confidence)
        current_reasons = list(confidence.reasons) if hasattr(confidence, "reasons") else []
        rule_names = ", ".join(m.get("rule_name", "UnknownRule") for m in critical_yara[:3])
        yara_reason = f"Static YARA Rule Triggered: {rule_names}"
        if yara_reason not in current_reasons:
            current_reasons.append(yara_reason)
        if engine == "ebpf":
            from monitor.verdict import ThreeStateVerdict, MALICIOUS
            confidence = ThreeStateVerdict(
                state=MALICIOUS,
                evidence=getattr(confidence, "evidence", []),
                reasons=current_reasons,
                experimental_rf_probability=getattr(confidence, "ml_probability", None),
                risk_score=max(current_risk, 95.0),
            )
        else:
            from ml.detector import AnomalyVerdict
            confidence = AnomalyVerdict(
                is_malicious=True,
                risk_score=max(current_risk, 95.0),
                ml_probability=confidence.ml_probability if hasattr(confidence, "ml_probability") else None,
                reasons=current_reasons
            )

    return is_malicious, confidence, graph_data, parsed_data, signature_matches, temporal_patterns, yara_matches, ngram_data, log_path

def send_gui_telemetry(event: str, payload: dict):
    import urllib.request
    import json
    try:
        url = "http://localhost:3000/api/telemetry"
        data = json.dumps({"event": event, "payload": payload}).encode("utf-8")
        req = urllib.request.Request(
            url, 
            data=data, 
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=2) as response:
            pass
    except Exception:
        pass

@app.command()
def analyze(
    target: Annotated[str, typer.Argument(help="Package name, bulk file, or installer")],
    type: Annotated[Optional[str], typer.Option("--type", "-t", help="Force 'pip', 'npm', 'dmg', 'exe', or 'bulk'")] = None,
    url: Annotated[Optional[str], typer.Option("--url", "-u", help="Optional URL for private dependencies")] = None,
    sarif: Annotated[Optional[str], typer.Option("--sarif", "-s", help="Output SARIF report to this file path")] = None,
    gui: Annotated[bool, typer.Option("--gui", "-g", help="Send analysis telemetry to running GUI dashboard")] = False,
    ai: Annotated[bool, typer.Option("--ai", help="Use local AI (Ollama + Qwen2.5-Coder) to verify findings.")] = False,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Dry-run mode to print raw LLM prompts/responses")] = False,
    controlled_network: Annotated[bool, typer.Option("--controlled-network", help="Enable controlled network/sinkhole mode (do not fully disconnect eth0).")] = False,
    engine: Annotated[str, typer.Option("--engine", help="Tracing engine: 'strace' or 'ebpf' (default: strace)")] = "strace",
    loader_path: Annotated[str, typer.Option("--loader-path", help="Path to tracetree-loader binary for eBPF engine (default: tracetree-loader)")] = "tracetree-loader",
    non_interactive: Annotated[bool, typer.Option("--non-interactive", help="Non-interactive run: exit non-zero on NEEDS_REVIEW or MALICIOUS.")] = False,
):
    """Run a behavioral cascade analysis on a suspicious target."""
    if engine not in ("strace", "ebpf"):
        console.print(f"[bold red]Error:[/] Invalid engine '{engine}'. Must be 'strace' or 'ebpf'.")
        raise typer.Exit(1)

    if engine == "ebpf":
        from sandbox.sandbox import check_ebpf_prerequisites, EbpfUnavailable
        try:
            check_ebpf_prerequisites(loader_path=loader_path)
        except EbpfUnavailable as e:
            console.print(f"\n[bold red]eBPF Unavailable:[/] {e}")
            raise typer.Exit(1)

    check_docker_preflight()

    # ── Background CVE auto-sync (non-blocking, triggers once per 24h) ──
    try:
        from monitor.cve_sync import auto_sync_background
        _sync_thread = auto_sync_background(nvd_api_key=os.getenv("NVD_API_KEY"))
        if _sync_thread:
            console.print("[dim italic]  📡 CVE threat intelligence update running in background...[/]")
    except Exception:
        pass

    # Pre-flight: build orchestrator once and reuse it in the analysis block (Issue 1 fix)
    orchestrator = None
    if ai:
        try:
            from orchestrator.ai_mesh import AIMeshOrchestrator
            orchestrator = AIMeshOrchestrator(dry_run=dry_run, verbose=dry_run)
            orchestrator.check_connection_health()
        except Exception as e:
            # output a CONNECTION_ERROR block to the console
            console.print("\n")
            console.print(Panel(
                f"[bold red]❌ CONNECTION_ERROR[/]\n\n"
                f"Failed to connect to local Ollama API on port 11434.\n"
                f"Error: {e}\n\n"
                f"Please verify that Ollama is running and the model [bold]qwen2.5-coder:7b[/] is pulled.\n"
                f"Run: [bold]ollama serve[/] to start the server.",
                title="[bold red]Orchestrator Health Check Failed[/]",
                border_style="red",
                expand=False
            ))
            sys.stdout.flush()
            sys.stderr.flush()
            # instead of defaulting to a "MALICIOUS" verdict
            raise typer.Exit(1)

    target_type = type if type else determine_target_type(target)

    console.print(Panel.fit(
        f"[bold cyan]TraceTree Security Analyzer[/]\n"
        f"Target: [bold yellow]{target}[/]\n"
        f"Analyzer Type: [bold green]{target_type.upper()}[/]",
        border_style="cyan"
    ))

    targets_to_analyze = []
    if target_type == "bulk":
        if Path(target).exists():
            with open(target, 'r') as f:
                targets_to_analyze = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        else:
            console.print(f"[bold red]Error:[/] Bulk file {target} not found.")
            raise typer.Exit(1)
        # Guess sub-type for bulk items
        sub_type = "npm" if "package.json" in target else "pip"
    elif target_type in ("bulk-pip", "bulk-npm"):
        sub_type = "pip" if "pip" in target_type else "npm"
        with open(target, 'r') as f:
            targets_to_analyze = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        target_type = "bulk"
    else:
        targets_to_analyze = [target]
        sub_type = target_type

    has_failure = False
    for current_target in targets_to_analyze:
        if gui:
            send_gui_telemetry("investigation_started", {
                "prompt": f"CLI Analysis: {current_target}",
                "userId": "CLI"
            })
            send_gui_telemetry("step_started", {
                "sessionId": "cli-session",
                "stepId": "sandbox",
                "name": "Sandbox Execution"
            })

        with Progress(
            SpinnerColumn("dots2", style="cyan"),
            TextColumn("[progress.description]{task.description}"),
            console=console,
            transient=False,
        ) as progress:
            is_malicious, confidence, graph_data, parsed_data, sig_matches, temp_patterns, yara_matches, ngram_data, log_path = perform_analysis(current_target, sub_type, progress, console, workspace_root=str(Path.cwd()), controlled_network=controlled_network, engine=engine, loader_path=loader_path)
            verdict = confidence
            risk_score = float(verdict.risk_score if hasattr(verdict, "risk_score") else verdict)
            ml_probability = verdict.ml_probability if hasattr(verdict, "ml_probability") else None
            reasons = list(verdict.reasons) if hasattr(verdict, "reasons") else []

        if not graph_data:
            has_failure = True
            console.print(f"[bold red]Error:[/] Sandbox/analysis failed for {current_target}.")
            if gui:
                send_gui_telemetry("step_completed", {
                    "sessionId": "cli-session",
                    "stepId": "sandbox",
                    "status": "failed"
                })
                send_gui_telemetry("investigation_completed", {
                    "verdict": "ERROR",
                    "confidence_score": 0.0,
                    "durationMs": 0,
                    "error": "Analysis failed to produce graph data"
                })
            continue

        if gui:
            send_gui_telemetry("step_completed", {
                "sessionId": "cli-session",
                "stepId": "sandbox",
                "status": "completed"
            })
            send_gui_telemetry("step_started", {
                "sessionId": "cli-session",
                "stepId": "analysis",
                "name": "Behavioral Analysis"
            })

        console.print("\n")
        console.print(Panel(
            build_cascade_tree(current_target, sub_type, graph_data),
            title=f"[bold]Cascade Graph: {current_target}[/]",
            border_style="magenta",
            expand=False
        ))

        # ── Flagged Behaviors (raw parser flags) ──
        flags = parsed_data.get("flags", [])
        behaviors_str = "\n".join([f"[bold red]•[/] {f}" for f in flags]) if flags else "[dim green]No suspicious footprints flagged.[/]"
        print_panel_with_trim(console, behaviors_str, title="[bold]Flagged Behaviors[/]", border_style="red" if flags else "green")

        # ── Behavioral Signatures (matched patterns) ──
        if sig_matches:
            sig_lines = []
            for sig in sig_matches:
                sev = sig["severity"]
                sev_icon = "🔴" if sev >= 8 else "🟡" if sev >= 5 else "🟢"
                evid_summary = "; ".join(sig["evidence"][:2])
                if len(sig["evidence"]) > 2:
                    evid_summary += f" (+{len(sig['evidence']) - 2} more)"
                sig_lines.append(f"{sev_icon} [bold]{sig['name']}[/] (severity {sev}/10) — {sig['description']}")
                sig_lines.append(f"   [dim]{evid_summary}[/]")
            sig_text = "\n".join(sig_lines)
            console.print(Panel(
                sig_text,
                title="[bold]⚠ Behavioral Signatures Matched[/]",
                border_style="yellow",
                expand=False,
            ))

        # ── Temporal Execution Patterns ──
        if temp_patterns:
            from monitor.timeline import summarize_patterns
            console.print(Panel(
                Text.from_ansi(summarize_patterns(temp_patterns)),
                title="[bold]⏱️  Temporal Execution Patterns[/]",
                border_style="cyan",
                expand=False,
            ))

        # ── YARA Rule Matches ──
        if yara_matches:
            yara_lines = []
            for ym in yara_matches:
                sev_icon = "🔴" if ym["severity"] == "critical" else "🟡" if ym["severity"] == "high" else "🟢"
                yara_lines.append(f"{sev_icon} [bold]{ym['rule_name']}[/] ({ym['severity']}) — {ym['description']}")
                yara_lines.append(f"   [dim]File: {ym['file_path']} | Matches: {', '.join(ym['matched_strings'][:3])}[/]")
            yara_text = "\n".join(yara_lines)
            console.print(Panel(
                yara_text,
                title="[bold]🔍 YARA Rule Matches[/]",
                border_style="yellow",
                expand=False,
            ))

        # ── Syscall N-gram Fingerprints ──
        if ngram_data and ngram_data.get("top_ngrams"):
            from monitor.ngrams import detect_suspicious_ngrams
            suspicious_ng = detect_suspicious_ngrams(ngram_data)
            ng_lines = []
            ng_lines.append(f"[dim]Fingerprint: [/][bold cyan]{ngram_data.get('fingerprint', 'N/A')}[/]  "
                            f"[dim]| Total syscalls: [/][bold]{ngram_data.get('total_syscalls', 0)}[/]  "
                            f"[dim]| Unique trigrams: [/][bold]{ngram_data.get('unique_ngrams', 0)}[/]")
            if suspicious_ng:
                ng_lines.append("")
                ng_lines.append("[bold yellow]⚠ Suspicious n-gram patterns:[/]")
                for sg in suspicious_ng:
                    ng_lines.append(f"  🔴 {sg['ngram']} — {sg['description']} (count: {sg['count']})")
            ng_lines.append("")
            ng_lines.append("[dim]Top trigrams:[/]")
            for ng, cnt in ngram_data["top_ngrams"][:5]:
                ng_lines.append(f"  {ng} → {cnt}")
            ng_text = "\n".join(ng_lines)
            console.print(Panel(
                ng_text,
                title="[bold]🧬 Syscall N-gram Fingerprint[/]",
                border_style="magenta",
                expand=False,
            ))

        # ── CVE Threat Intelligence ──
        try:
            from rich.markup import escape as _resc
            from monitor.cve_sync import match_cves_for_target, load_audit_trail
            _cve_trail = load_audit_trail()
            if _cve_trail.get("cves"):
                _cve_matches = match_cves_for_target(
                    current_target, sub_type, parsed_data.get("events", []), _cve_trail
                )
                if _cve_matches:
                    _cve_lines = []
                    for _cve in _cve_matches[:5]:
                        # Escape all external-sourced strings before embedding in Rich markup
                        _cve_id = _resc(str(_cve.get("id", "")))
                        _sev = _resc(str(_cve.get("severity", "UNKNOWN")))
                        _score = _cve.get("cvss_score")
                        _score_str = f" CVSS {_score}" if _score else ""
                        _kev_badge = "  🚨 [bold red]CISA KEV[/]" if _cve.get("cisa_kev") else ""
                        _cve_lines.append(
                            f"🔴 [bold]{_cve_id}[/] ({_sev}{_score_str}){_kev_badge}"
                        )
                        _desc = _resc(str(_cve.get("description", ""))[:120])
                        _ellipsis = "..." if len(_cve.get("description", "")) > 120 else ""
                        _cve_lines.append(f"   [dim]{_desc}{_ellipsis}[/]")
                        if _cve.get("suggested_action"):
                            _action = _resc(str(_cve["suggested_action"]))
                            _cve_lines.append(f"   [bold yellow]→ Action:[/] {_action}")
                        if _cve.get("mitre_technique"):
                            _mitre = _resc(str(_cve["mitre_technique"]))
                            _cve_lines.append(f"   [dim]MITRE: {_mitre}[/]")
                        if _cve.get("_match_reasons"):
                            _reasons = _resc("; ".join(_cve["_match_reasons"]))
                            _cve_lines.append(f"   [dim cyan]Match: {_reasons}[/]")
                        _cve_lines.append("")
                    console.print(Panel(
                        "\n".join(_cve_lines).strip(),
                        title=f"[bold]🛡️ CVE Threat Intelligence ({len(_cve_matches)} matched)[/]",
                        border_style="red",
                        expand=False,
                    ))
        except Exception:
            pass

        # ── AI-native Triage (Legs 1-4, 5 & 8) ──
        # Issues 1 & 2 fix: reuse pre-flight orchestrator; guard against silent verdict corruption.
        ai_triage_ran = False
        ai_analyst_report = None
        if ai and graph_data and orchestrator is not None:
            try:
                from orchestrator.ai_mesh import render_ai_triage_panel, TriageResult
                console.print("\n[bold cyan]🧠 Running AI-native triage logic (Qwen2.5-Coder)...[/]")
                # Reuse the already-health-checked orchestrator from the pre-flight block.
                # No second AIMeshOrchestrator construction; no second check_connection_health() call.

                # 1. Legs 1 & 2: Syscall Simplifier
                syscall_events = parsed_data.get("events", [])
                syscall_results = orchestrator.simplify_syscall_log(syscall_events)
                render_ai_triage_panel("Legs 1 & 2: Syscall Simplifier", syscall_results)

                # 2. Legs 3 & 4: Anomaly Feature Vector
                from ml.detector import map_features
                feature_vector = map_features(graph_data, parsed_data)
                sensor_names = [
                    "node_count", "edge_count", "network_connections", "file_reads",
                    "execve_count", "total_severity", "suspicious_networks",
                    "sensitive_files", "max_severity", "temporal_pattern_count"
                ]
                feature_dict = dict(zip(sensor_names, feature_vector))
                feature_results = orchestrator.describe_feature_vector(feature_dict)
                render_ai_triage_panel("Legs 3 & 4: Anomaly Feature Vector", feature_results)

                # 3. Legs 5 & 8: False Positive Jury
                critical_yara = [m for m in yara_matches if m.get("severity") in ("critical", "high")]
                max_dynamic_sev = graph_data.get("stats", {}).get("max_severity", 0.0)
                yara_sev_boost = 10.0 if critical_yara else 0.0

                all_sig_names = [m["name"] for m in sig_matches] if sig_matches else []
                parser_flags = parsed_data.get("flags", [])
                suspicious_networks = graph_data.get("stats", {}).get("suspicious_network_count", 0)
                sensitive_files = graph_data.get("stats", {}).get("sensitive_file_count", 0)
                concrete_evidence_count = (
                    len(all_sig_names)
                    + len(temp_patterns)
                    + len(yara_matches)
                    + len(parser_flags)
                    + suspicious_networks
                    + sensitive_files
                )
                matched_rule = {
                    "rule_name": all_sig_names[0] if all_sig_names else (f"YARA:{critical_yara[0]['rule_name']}" if critical_yara else "NO_CONCRETE_DETECTION"),
                    "all_signatures": all_sig_names + [f"YARA:{m['rule_name']}" for m in critical_yara],
                    "temporal_patterns": [p.get("pattern", str(p)) for p in temp_patterns] if temp_patterns else [],
                    "concrete_evidence_count": concrete_evidence_count,
                    # The jury must receive observed event severity, never the
                    # already-derived risk score that it is meant to review.
                    "severity": max(max_dynamic_sev, yara_sev_boost)
                }
                package_metadata = {
                    "target_name": Path(current_target).name,
                    "type": sub_type,
                    "total_severity": parsed_data.get("stats", {}).get("total_severity", 0.0),
                    "file_count": parsed_data.get("stats", {}).get("file_count", 0),
                    "concrete_evidence_count": concrete_evidence_count,
                }
                triage_results = orchestrator.triage_false_positive(matched_rule, package_metadata)

                render_ai_triage_panel("Legs 5 & 8: False Positive Jury", triage_results.__dict__)
                ai_triage_ran = True

                # Legs 6 & 7: MCP Security Remediation — only fires for MCP targets
                if sub_type == "mcp":
                    try:
                        import ast as _ast
                        from pathlib import Path as _Path
                        _target_path = _Path(current_target)
                        vulnerable_schema: dict = {"file": _target_path.name, "tools": []}
                        try:
                            _src = _target_path.read_text(errors="replace")
                            _tree = _ast.parse(_src)
                            for _node in _ast.walk(_tree):
                                if isinstance(_node, _ast.FunctionDef):
                                    vulnerable_schema["tools"].append(_node.name)
                        except Exception:
                            pass
                        _failing = (
                            ", ".join(m["rule_name"] for m in yara_matches) if yara_matches
                            else ", ".join(s["name"] for s in sig_matches) if sig_matches
                            else "suspicious behavior detected by static analysis"
                        )
                        mcp_remediation = orchestrator.explain_mcp_remediation(vulnerable_schema, _failing)
                        render_ai_triage_panel("Legs 6 & 7: MCP Security Remediation", mcp_remediation)
                    except Exception as _mcp_err:
                        console.print(f"[yellow]⚠ Legs 6 & 7 skipped: {_mcp_err}[/]")

                # Hard guard: LLM override only allowed when deterministic rules permit.
                # triage_false_positive() applies the primary guards; this is a defence-in-depth
                # check in case a new LLM or prompt change regresses the behaviour.
                if triage_results.is_false_positive():
                    if critical_yara:
                        console.print("[bold yellow]⚠ AI False Positive Jury suggested CLEAN, but Static YARA Hard-Lock rejected the override.[/]")
                        reasons.append("AI False Positive Jury override rejected due to Static YARA Hard-Lock")
                    else:
                        console.print("[bold green]✔ AI False Positive Jury has OVERRIDDEN the verdict to CLEAN![/]")
                        is_malicious = False
                        risk_score = triage_results.confidence * 100.0
                        reasons.append(f"AI False Positive Jury override (confidence {triage_results.confidence * 100.0:.1f}%)")

                # Analyst report is generated after the receipt (see post-verdict block below).
                # We store the orchestrator reference so the post-verdict block can call it.
                # ai_analyst_report is populated there once the receipt exists.
            except Exception as e:
                import logging as _logging
                _logging.getLogger("tracetree.cli").exception("AI Triage failed")
                console.print(
                    f"[bold red]❌ AI Triage failed — verdict is based on static analysis only:[/] {e}"
                )

        # Issue 2 fix: surface a clear warning when --ai was requested but triage did not complete.
        if ai and not ai_triage_ran:
            console.print(
                "[bold yellow]⚠ WARNING: AI triage did not complete. "
                "Final verdict reflects static analysis only.[/]"
            )

        # ── Final Verdict ──
        if engine == "ebpf":
            v_state = getattr(verdict, "state", "MALICIOUS" if is_malicious else "CLEAN")
            if v_state == "MALICIOUS":
                verdict_text = Text("\n  MALICIOUS  \n", style="bold white on red", justify="center")
                conf_style = "bold red"
            elif v_state == "NEEDS_REVIEW":
                verdict_text = Text("\n  NEEDS_REVIEW  \n", style="bold black on yellow", justify="center")
                conf_style = "bold yellow"
            else:
                verdict_text = Text("\n  CLEAN  \n", style="bold white on green", justify="center")
                conf_style = "bold green"

            console.print(Align.center(Panel.fit(verdict_text, title="Final Verdict", border_style=conf_style.split()[-1])))

            ev_items = getattr(verdict, "evidence", [])
            if ev_items:
                ev_ids = [getattr(e, "id", str(e)) for e in ev_items]
                console.print(Align.center(Text(f"Hard Evidence IDs: {', '.join(ev_ids)}", style="bold red")))

            if ml_probability is not None:
                console.print(Align.center(Text(f"ML Model Probability (experimental): {ml_probability:.1f}%", style="cyan")))
            console.print(Align.center(Text(f"Rule-based Risk Score: {risk_score:.1f}/100", style=conf_style)))
        else:
            # strace path completely unchanged
            if is_malicious:
                verdict_text = Text("\n  MALICIOUS  \n", style="bold white on red", justify="center")
                conf_style = "bold red"
            else:
                verdict_text = Text("\n  CLEAN  \n", style="bold white on green", justify="center")
                conf_style = "bold green"

            console.print(Align.center(Panel.fit(verdict_text, title="Final Verdict", border_style=conf_style.split()[-1])))
            if ml_probability is not None:
                console.print(Align.center(Text(f"ML Model Probability: {ml_probability:.1f}%", style="cyan")))
            console.print(Align.center(Text(f"Rule-based Risk Score: {risk_score:.1f}/100", style=conf_style)))
        
        if reasons:
            reasons_str = "\n".join([f"[bold red]•[/] {r}" for r in reasons])
            print_panel_with_trim(console, reasons_str, title="[bold]Verdict Logic / Risk Explanations[/]", border_style="yellow")

        # Summary line with both signatures and temporal patterns
        extras = []
        if sig_matches:
            extras.append(f"Signatures: {', '.join(m['name'] for m in sig_matches)}")
        if temp_patterns:
            extras.append(f"Temporal: {', '.join(p['pattern_name'] for p in temp_patterns)}")
        if yara_matches:
            extras.append(f"YARA: {', '.join(m['rule_name'] for m in yara_matches)}")
        if ngram_data and ngram_data.get("fingerprint"):
            extras.append(f"N-gram FP: {ngram_data['fingerprint']}")
        if extras:
            console.print(Align.center(Text(" | ".join(extras), style="dim yellow")))

        # ── SARIF Report Export ──
        sinkhole_summary = None
        if log_path:
            try:
                from sandbox.sinkhole import load_sinkhole_summary
                sinkhole_summary = load_sinkhole_summary(log_path)
            except Exception as _sh_err:
                console.print(f"[bold yellow]⚠ Sinkhole summary load failed: {_sh_err}[/]")

        if sarif:
            from monitor.sarif import generate_sarif_report
            sarif_path = sarif if len(targets_to_analyze) == 1 else f"{sarif}_{current_target}.json"
            try:
                sarif_json = generate_sarif_report(
                    target=current_target,
                    parsed_data=parsed_data,
                    graph_data=graph_data,
                    signature_matches=sig_matches,
                    temporal_patterns=temp_patterns,
                    yara_matches=yara_matches,
                    ngram_data=ngram_data,
                    is_malicious=is_malicious,
                    confidence=risk_score,
                    output_path=sarif_path,
                    sinkhole_summary=sinkhole_summary,
                )
                console.print(f"[bold green]✔[/] [dim]SARIF report written to {sarif_path}[/]")
            except Exception as e:
                console.print(f"[bold red]✖[/] [dim]SARIF export failed: {e}[/]")

        # ── Behavior Receipt (always generated, independent of --ai) ──
        import json as _json
        from orchestrator.ai_mesh import build_behavior_receipt, render_terminal_receipt
        from orchestrator.session import create_session, save_json, save_text, save_metadata, copy_file, append_index
        from ml.detector import AnomalyVerdict as _AV

        _final_verdict = _AV(is_malicious, risk_score, ml_probability, reasons)
        receipt = build_behavior_receipt(
            target=current_target,
            target_type=sub_type,
            verdict=_final_verdict,
            graph_data=graph_data,
            parsed_data=parsed_data,
            sig_matches=sig_matches,
            temp_patterns=temp_patterns,
            yara_matches=yara_matches,
            log_path=log_path,
            controlled_network=controlled_network,
            engine=engine,
        )

        terminal_receipt_text = render_terminal_receipt(receipt)

        # Create persistent session directory
        try:
            session_id, session_path = create_session(current_target)

            save_json(session_path, "receipt.json", receipt)
            save_text(session_path, "terminal_receipt.txt", terminal_receipt_text)
            if yara_matches:
                save_json(session_path, "yara_findings.json", yara_matches)

            copy_file(session_path, log_path, "runtime.log")
            if log_path:
                _sh_sidecar = Path(log_path).with_name(f"{Path(log_path).stem}_sinkhole.jsonl")
                if _sh_sidecar.exists():
                    copy_file(session_path, str(_sh_sidecar), "sinkhole_events.jsonl")

            _metadata = {
                "target": current_target,
                "target_type": sub_type,
                "session_id": session_id,
                "ai_enabled": ai,
                "controlled_network": controlled_network,
                "receipt_run_id": receipt.get("run_id"),
            }
            save_metadata(session_path, _metadata)

            # If AI ran, generate analyst report now (receipt exists) and persist it
            if ai and orchestrator is not None and ai_triage_ran:
                try:
                    console.print("[bold cyan]🧠 Generating AI Analyst Report (Explainer)...[/]")
                    from orchestrator.ai_mesh import render_ai_triage_panel
                    ai_analyst_report = orchestrator.generate_analyst_report(receipt)
                    render_ai_triage_panel("Analyst Report", ai_analyst_report)
                    save_json(session_path, "analyst_report.json", ai_analyst_report)
                    # Plain-text markdown version
                    _md = (
                        f"# Analyst Report\n\n"
                        f"## Summary\n{ai_analyst_report.get('summary', '')}\n\n"
                        f"## Risk Assessment\n{ai_analyst_report.get('risk_assessment', '')}\n\n"
                        f"## Recommendation\n{ai_analyst_report.get('recommendation', '')}\n"
                    )
                    save_text(session_path, "analyst_report.md", _md)
                except Exception as _ae:
                    console.print(f"[bold yellow]⚠ Analyst report failed: {_ae}[/]")

            append_index(
                session_id=session_id,
                session_path=session_path,
                target=current_target,
                verdict="suspicious" if is_malicious else "clean",
            )

            console.print(f"\n[bold green]✔[/] [dim]Session saved → {session_path}[/]")
        except Exception as _se:
            console.print(f"[bold yellow]⚠ Session persistence failed: {_se}[/]")

        # Display terminal receipt
        console.print("\n")
        console.print(Panel(
            terminal_receipt_text,
            title="[bold]Behavior Receipt[/]",
            border_style="cyan",
            expand=False,
        ))

        console.rule(style="dim")

        # ── Container Resource Usage ──
        res_stats = parsed_data.get("stats", {})
        if res_stats.get("peak_memory_kb") or res_stats.get("disk_used_kb"):
            mem_mb = round(res_stats.get("peak_memory_kb", 0) / 1024, 1)
            disk_mb = round(res_stats.get("disk_used_kb", 0) / 1024, 1)
            file_count = res_stats.get("file_count", 0)
            res_text = (
                f"[dim]Peak memory:[/] [bold]{mem_mb} MB[/]  "
                f"[dim]| Disk used:[/] [bold]{disk_mb} MB[/]  "
                f"[dim]| Files installed:[/] [bold]{file_count}[/]"
            )
            console.print(Panel(
                res_text,
                title="[bold]📊 Container Resource Usage[/]",
                border_style="green",
                expand=False,
            ))

        if gui:
            import json as _json_helper
            from monitor.ngrams import detect_suspicious_ngrams
            suspicious_ng = detect_suspicious_ngrams(ngram_data) if (ngram_data and ngram_data.get("top_ngrams")) else []
            findings_dict = {
                "pid": current_target,
                "target_type": sub_type,
                "is_malicious": is_malicious,
                "confidence_score": risk_score,
                "total_severity": parsed_data.get("total_severity_score", 0.0),
                "flagged_behaviors": flags,
                "behavioral_signatures": [{
                    "name": s["name"],
                    "severity": s["severity"],
                    "description": s["description"],
                    "evidence": s["evidence"]
                } for s in sig_matches],
                "yara_matches": [{
                    "rule_name": y["rule_name"],
                    "severity": y["severity"],
                    "description": y["description"]
                } for y in yara_matches],
                "suspicious_ngrams": [s["ngram"] for s in suspicious_ng],
                "events": parsed_data.get("events", [])[:50],  # cap at 50 events
                "network_destinations": parsed_data.get("network_destinations", [])
            }
            send_gui_telemetry("step_completed", {
                "sessionId": "cli-session",
                "stepId": "analysis",
                "status": "completed",
                "findings": _json_helper.dumps(findings_dict)
            })
            send_gui_telemetry("investigation_completed", {
                "verdict": "MALICIOUS" if is_malicious else "CLEAN",
                "confidence_score": risk_score,
                "durationMs": 0
            })

        if engine == "ebpf":
            is_non_interactive = non_interactive or (not sys.stdout.isatty())
            if is_non_interactive:
                v_state = getattr(verdict, "state", "MALICIOUS" if is_malicious else "CLEAN")
                if v_state == "MALICIOUS":
                    raise typer.Exit(1)
                elif v_state == "NEEDS_REVIEW":
                    raise typer.Exit(2)

    if has_failure:
        raise typer.Exit(1)

def train_cli():
    """CLI entrypoint dynamically executing cascade-train"""
    from rich.prompt import Prompt
    from rich.text import Text
    from rich.align import Align
    import os
    import sys
    from pathlib import Path

    # Ensure project root is in path so we can dynamically import ingest scripts
    project_root = Path(__file__).parent.absolute()
    if str(project_root) not in sys.path:
        sys.path.insert(0, str(project_root))

    console.print("\n")
    title = Text(" TRACETREE ONLINE TRAINING PIPELINE ", style="bold white on blue")
    desc = Text("\nConnect to MalwareBazaar, fetch live global malware, and train your behavioral model.", style="italic cyan")
    console.print(Align.center(Panel(title + desc, border_style="blue", expand=False)))
    console.print()

    auth_key = os.getenv("MALWAREBAZAAR_AUTH_KEY", "").strip()
    if not auth_key:
        console.print(Align.center(Panel(
            "[bold yellow]Authentication Required[/]\n\n"
            "To legitimately fetch live malware samples from the internet,\n"
            "you need a MalwareBazaar Auth Key.\n\n"
            "[dim]If you do not have one, you can press Enter to skip (model will train on the local malicious_packages.txt dataset only).[/]",
            border_style="yellow", expand=False
        )))
        console.print()
        
        auth_key = Prompt.ask("[bold magenta]Enter MalwareBazaar Auth Key[/]", password=True)
        if auth_key:
            os.environ["MALWAREBAZAAR_AUTH_KEY"] = auth_key
            console.print("\n[bold green]✔ Key accepted. Initiating online data ingestion...[/]\n")
        else:
            console.print("\n[dim italic]No key provided. Training on local malicious_packages.txt dataset...[/]\n")
    else:
        console.print("[bold green]✔ Found MALWAREBAZAAR_AUTH_KEY in environment. Initiating fetch...[/]\n")

    if auth_key:
        try:
            try:
                from scripts import ingest_malwarebazaar
            except ImportError:
                import ingest_malwarebazaar
            console.print(Panel("[bold cyan]Fetching Samples & Parsing Sandbox Footprints[/]", border_style="cyan", expand=False))
            ingest_malwarebazaar.main()
            console.print("\n[bold green]✔ Online sandbox ingestion complete![/]\n")
        except ImportError as e:
            console.print(f"[bold red]Could not find ingestion script:[/] {e}")
        except Exception as e:
            console.print(f"[bold red]Failed to fetch from MalwareBazaar:[/] {e}")

    console.print(Align.center(Panel("[bold magenta]Training Random Forest ML Model[/]", border_style="magenta", expand=False)))
    
    from ml.trainer import train_model
    train_model()


@app.command()
def mcp(
    npm: str = typer.Option(None, "--npm", "-n", help="NPM package name (e.g. @modelcontextprotocol/server-github)"),
    path: str = typer.Option(None, "--path", "-p", help="Local path to an MCP server project"),
    allow_network: bool = typer.Option(False, "--allow-network", help="Allow outbound network from the sandbox"),
    transport: str = typer.Option(None, "--transport", "-t", help="Force transport: 'stdio' or 'http'"),
    port: int = typer.Option(3000, "--port", help="Port for HTTP/SSE transport"),
    output: str = typer.Option("report", "--output", "-o", help="Output format: 'report' (Rich console) or 'json'"),
    tool_delay: float = typer.Option(2.0, "--delay", help="Seconds between tool calls during analysis"),
    timeout: int = typer.Option(60, "--timeout", help="Maximum seconds for the analysis session"),
):
    """
    Run an MCP (Model Context Protocol) server security analysis.

    Spins up the server inside a Docker sandbox, acts as a simulated MCP
    client, invokes every discovered tool with safe synthetic arguments and
    adversarial probes, then classifies the behavioral trace for threats.
    """
    check_docker_preflight()

    # Resolve target
    if npm:
        target = npm
        target_type = "npm"
    elif path:
        target = path
        target_type = "local"
        if not Path(path).exists():
            console.print(f"[bold red]Error:[/] Local path not found: {path}")
            raise typer.Exit(1)
    else:
        console.print("[bold red]Error:[/] Provide either --npm <package> or --path <directory>.")
        raise typer.Exit(1)

    console.print(Panel.fit(
        f"[bold cyan]TraceTree MCP Security Analyzer[/]\n"
        f"Target: [bold yellow]{target}[/]\n"
        f"Transport: [bold green]{(transport or 'auto').upper()}[/]\n"
        f"Network: [bold {'green' if allow_network else 'red'}]{'allowed' if allow_network else 'blocked'}[/]",
        border_style="cyan",
    ))
    console.print()

    from mcp.sandbox import run_mcp_sandbox
    from mcp.client import MCPClient
    from mcp.features import extract_mcp_features, detect_server_type
    from mcp.classifier import classify_mcp_threats, compute_risk_score
    from mcp.report import generate_mcp_report
    from monitor.parser import parse_strace_log
    from graph.builder import build_cascade_graph
    from ml.detector import detect_anomaly

    # Step 1 — Sandbox
    with Progress(
        SpinnerColumn("dots2", style="cyan"),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=False,
    ) as progress:
        task = progress.add_task(f"[yellow]Sandboxing MCP server: {target}...", total=None)
        sandbox_result = run_mcp_sandbox(
            target=target,
            target_type=target_type,
            allow_network=allow_network,
            port=port,
            transport=transport or "stdio",
            timeout=timeout,
            tool_delay=tool_delay,
        )
        log_path = sandbox_result.get("log_path") if sandbox_result else None
        sinkhole_log = sandbox_result.get("sinkhole_log") if sandbox_result else None
        manifest = (sandbox_result.get("manifest") if sandbox_result else None) or {}
        if log_path and Path(log_path).exists():
            progress.update(task, description=f"[bold green]✔[/] [dim]Sandbox complete: {Path(log_path).name}[/]")
        else:
            progress.update(task, description=f"[bold red]✖[/] [dim]Sandbox failed.[/]")
            console.print("\n[bold red]Analysis aborted — sandbox did not produce a trace log.[/]")
            raise typer.Exit(1)

    # Step 2 — Parse strace (existing pipeline)
    with Progress(
        SpinnerColumn("dots2", style="cyan"),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=False,
    ) as progress:
        task = progress.add_task("[yellow]Parsing strace log...", total=None)
        try:
            parsed_data = parse_strace_log(log_path)
            progress.update(task, description=f"[bold green]✔[/] [dim]Parsed {len(parsed_data.get('events', []))} events[/]")
        except Exception as e:
            progress.update(task, description=f"[bold red]✖[/] [dim]Parser failed: {e}[/]")
            parsed_data = {"events": [], "flags": [], "processes": {}}

    # Step 3 — Build graph (existing pipeline)
    graph_data = {}
    is_malicious = False
    ml_confidence = 0.0
    try:
        graph_data = build_cascade_graph(parsed_data)
        is_malicious, ml_confidence = detect_anomaly(graph_data, parsed_data)
    except Exception:
        pass

    # Step 4 — MCP client results (handshake/discovery/invocation happened IN-CONTAINER)
    console.print("\n")
    console.print(Panel("[bold magenta]In-Container MCP Session — Handshake, Tool Discovery & Invocation[/]", border_style="magenta", expand=False))

    connected = bool(manifest.get("connected"))
    tools = manifest.get("tools", []) or []
    call_log = manifest.get("call_log", []) or []
    adversarial_log = manifest.get("adversarial_log", []) or []

    if connected:
        console.print(f"[bold green]✔[/] Handshake OK — discovered [bold]{len(tools)}[/] tool(s)")
        console.print(f"[bold green]✔[/] Invoked [bold]{len(call_log)}[/] tool call(s), "
                       f"sent [bold]{len(adversarial_log)}[/] adversarial probe(s)")
    else:
        err = manifest.get("error") or manifest.get("server_stderr_tail", "")
        console.print("[bold yellow]⚠ In-container MCP handshake did not complete. "
                       "Analysis based on strace + sinkhole trace.[/]")
        if err:
            console.print(f"[dim]server note: {str(err)[:200]}[/dim]")

    # Static prompt-injection scan over the discovered tool manifest (host-side, no exec).
    pi_scanner = MCPClient()
    pi_scanner._scan_tool_manifests(tools)
    prompt_injection_findings = pi_scanner.prompt_injection_findings

    # Step 5 — Extract MCP-specific features
    console.print("\n")
    console.print(Panel("[bold yellow]Extracting MCP-Specific Features from Syscall Trace[/]", border_style="yellow", expand=False))

    server_type = detect_server_type(target, [t.get("description", "") for t in tools])
    if server_type:
        console.print(f"[dim]Detected server type: [bold]{server_type}[/][/dim]")

    from mcp.features import merge_sinkhole_features

    features = extract_mcp_features(
        log_path=log_path,
        call_log=call_log,
        adversarial_log=adversarial_log,
        server_type=server_type,
    )
    # Merge the in-container sinkhole egress signal (decisive covert-egress feature).
    features = merge_sinkhole_features(features, sinkhole_log)
    if features.get("sinkhole_unexpected_domains", 0) > 0:
        console.print(f"[bold red]✖ Sinkhole caught phone-home to non-allowlisted domain(s): "
                       f"{features.get('sinkhole_domains')}[/]")

    # Step 6 — Classify threats
    console.print("\n")
    console.print(Panel("[bold red]Running Rule-Based Threat Classification[/]", border_style="red", expand=False))

    threats = classify_mcp_threats(
        features=features,
        prompt_injection_findings=prompt_injection_findings,
        adversarial_log=adversarial_log,
        server_type=server_type,
    )
    risk_score = compute_risk_score(threats)

    baseline_comparison = features.get("baseline_comparison", {})

    # --- Rules-first verdict (demote the artifact RandomForest) -------------------
    # The 10-feature RF (detect_anomaly) is a dataset-source artifact on the npm/MCP
    # workload (it learned "high syscall counts == malware" from pip-install sdists),
    # so it must NOT drive the verdict. The rule classifier — above all the sinkhole
    # covert-egress signal — is decisive. The RF is kept only as an advisory note that
    # can never, on its own, flip a rules-CLEAN server to malicious.
    rules_malicious = risk_score in ("high", "critical")
    if is_malicious and not rules_malicious:
        console.print("[dim]Note: legacy ML flagged activity, but rules are clean — "
                      "ML is advisory only on the npm/MCP path and does not drive the verdict.[/dim]")
    verdict_is_malicious = rules_malicious

    # Step 7 — Generate report
    console.print("\n")
    report_output = generate_mcp_report(
        target=target,
        server_type=server_type,
        tools=tools,
        features=features,
        threats=threats,
        prompt_injection_findings=prompt_injection_findings,
        adversarial_log=adversarial_log,
        risk_score=risk_score,
        baseline_comparison=baseline_comparison,
        # ml_* fields must reflect the model's ACTUAL advisory output, not the
        # rules verdict — otherwise the report shows an "ML verdict" the model
        # never produced. The rules result (risk_score) still drives exit status.
        is_malicious=is_malicious,
        ml_confidence=ml_confidence,
        output_format=output,
    )

    if output == "json" and report_output:
        console.print(report_output)

    # 3-state verdict exit code: CLEAN=0, MALICIOUS=1, NEEDS_REVIEW=2 (rules-first).
    if risk_score in ("high", "critical"):
        raise typer.Exit(1)
    if risk_score == "medium":
        raise typer.Exit(2)
    raise typer.Exit(0)


# ------------------------------------------------------------------ #
#  Session guardian — watch & check commands
# ------------------------------------------------------------------ #

def _session_dir() -> Path:
    """Return a user-private session dir (avoids world-readable /tmp on shared hosts).

    Override with TRACETREE_SESSION_DIR env var (useful in test environments where
    the default XDG path may not be writable or stat-able due to sandbox restrictions).
    """
    override = os.environ.get("TRACETREE_SESSION_DIR")
    if override:
        base = Path(override)
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
        return base
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    base = Path(xdg) / "tracetree" if xdg else Path.home() / ".local" / "share" / "tracetree" / "sessions"
    try:
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
    except (FileExistsError, OSError):
        # exist_ok=True should suppress EEXIST; some sandbox/OS configurations
        # surface EEXIST before Python's suppression logic runs.  If the path
        # is already a directory (confirmed by is_dir), proceed silently.
        # OSError may also occur in restricted environments.
        pass
    return base

_SESSION_DIR = _session_dir()


def _run_analysis_for_diff(target: str, target_type: str, progress, console, workspace_root: str = None) -> Dict[str, Any]:
    """Run analysis and return a dict suitable for diff comparison."""
    is_malicious, confidence, graph_data, parsed_data, sig_matches, temp_patterns, yara_matches, ngram_data, log_path = perform_analysis(target, target_type, progress, console, workspace_root=workspace_root)
    return {
        "parsed_data": parsed_data,
        "graph_data": graph_data,
        "signature_matches": sig_matches,
        "temporal_patterns": temp_patterns,
        "yara_matches": yara_matches,
        "ngram_data": ngram_data,
        "is_malicious": is_malicious,
        "confidence": confidence,
    }


def _get_session_lock_path(repo_path: Path) -> Path:
    """Return the lockfile path for a given repo directory."""
    import hashlib
    _SESSION_DIR.mkdir(parents=True, exist_ok=True)
    name_hash = hashlib.md5(str(repo_path.resolve()).encode()).hexdigest()[:12]
    return _SESSION_DIR / f"{name_hash}.pid"


def _acquire_session_lock(repo_path: Path) -> Optional[Path]:
    """
    Try to acquire a session lock using atomic file creation.
    Returns the lockfile path on success, or None if another session
    is already running for this repo.
    """
    lock = _get_session_lock_path(repo_path)

    # First check: if lock exists and process is alive, bail out
    if lock.exists():
        try:
            pid = int(lock.read_text().strip())
            os.kill(pid, 0)  # process still exists
            return None
        except (ProcessLookupError, ValueError, PermissionError):
            # Stale lockfile — clean it up and proceed to atomic acquire
            lock.unlink(missing_ok=True)

    # Atomic acquire: O_CREAT | O_EXCL ensures only one process succeeds
    try:
        fd = os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        with os.fdopen(fd, 'w') as f:
            f.write(str(os.getpid()))
        return lock
    except FileExistsError:
        # Another process won the race — check if it's still alive
        try:
            pid = int(lock.read_text().strip())
            os.kill(pid, 0)
            return None
        except (ProcessLookupError, ValueError, PermissionError, FileNotFoundError):
            # Stale lock from the race winner — clean up and retry once
            lock.unlink(missing_ok=True)
            try:
                fd = os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
                with os.fdopen(fd, 'w') as f:
                    f.write(str(os.getpid()))
                return lock
            except FileExistsError:
                return None


def _release_session_lock(repo_path: Path) -> None:
    """Remove the session lockfile."""
    lock = _get_session_lock_path(repo_path)
    lock.unlink(missing_ok=True)


def _show_spider(console: Console, spider, state: str = "idle"):
    """Render the spider mascot in a small panel above the main output."""
    spider.set_state(state)
    art = spider.render().strip()
    console.print(Align.center(Panel(
        Text(art, style="cyan"),
        border_style="green",
        padding=(0, 2),
    )))
    console.print()


@app.command()
def watch(
    repo: str = typer.Argument(
        ...,
        help="Local repo path or Git URL to watch.",
    ),
    check: str = typer.Option(
        None,
        "--check", "-c",
        help="On-demand deep scan of a specific file or command.",
    ),
    output: str = typer.Option(
        "report",
        "--output", "-o",
        help="Output format: 'report' (Rich console) or 'json'.",
    ),
):
    """
    Run the TraceTree session guardian on a repository.

    Starts a background sandbox analysis and displays live status updates
    with the spider mascot keeping watch.  Press Ctrl+C to stop.
    """
    check_docker_preflight()

    # Resolve repo path
    repo_path = Path(repo)
    repo_url = None
    if not repo_path.exists():
        # Assume it's a URL — for now treat the URL itself as a label
        repo_url = repo
        repo_path = Path.cwd()
        console.print(f"[dim]Treating '{repo}' as remote label; watching current directory.[/]")

    # Acquire session lock
    lock_path = _acquire_session_lock(repo_path)
    if lock_path is None:
        console.print(Panel(
            f"[bold yellow]A watcher is already active for this directory.[/]\n"
            f"Path: [dim]{repo_path}[/]\n\n"
            f"Use [bold]twig check {check}[/] to send an on-demand scan, "
            f"or stop the existing watcher first.",
            title="[bold]Session Already Running[/]",
            border_style="yellow",
            expand=False,
        ))
        return

    from watcher.session import SessionWatcher
    from mascot.spider import SpiderMascot

    spider = SpiderMascot()
    watcher = SessionWatcher(str(repo_path), repo_url=repo_url)

    # Show spider mascot
    _show_spider(console, spider, "idle")

    console.print(Panel(
        f"[bold cyan]TraceTree is watching this session…[/]\n"
        f"Repo: [bold]{repo_path}[/]",
        border_style="cyan",
        padding=(0, 2),
    ))
    console.print()

    watcher.start()

    # Handle optional on-demand check
    if check is not None:
        spider.set_state("scanning")
        _show_spider(console, spider, "scanning")
        console.print(Panel(
            f"[bold yellow]On-demand scan:[/] {check}",
            border_style="yellow",
            expand=False,
        ))
        result = watcher.check_path(check)
        if result.get("error"):
            console.print(f"[bold red]Error:[/] {result['error']}")
        else:
            is_mal = result.get("malicious", False)
            conf = result.get("confidence", 0.0)
            threats = result.get("threats", [])

            if is_mal:
                verdict_text = Text("\n  MALICIOUS  \n", style="bold white on red", justify="center")
                conf_style = "bold red"
            else:
                verdict_text = Text("\n  CLEAN  \n", style="bold white on green", justify="center")
                conf_style = "bold green"

            console.print(Align.center(Panel.fit(verdict_text, title="Final Verdict", border_style=conf_style.split()[-1])))
            console.print(Align.center(Text(f"Confidence Score: {conf}%", style=conf_style)))

            if threats:
                behaviors_str = "\n".join([f"[bold red]•[/] {f}" for f in threats])
                print_panel_with_trim(console, behaviors_str, title="[bold]Flagged Behaviors[/]", border_style="red")

        console.print()

    # Main live-status loop
    try:
        while True:
            status = watcher.get_status()
            phase = status.get("phase", "unknown")

            if phase in ("done", "error", "stopped"):
                break

            phase_icons = {
                "idle": "⏸",
                "cloning": "📥",
                "sandboxing": "🔒",
                "analyzing": "🔍",
            }
            icon = phase_icons.get(phase, "⏳")

            threats_count = len(status.get("threats", []))
            conf = status.get("confidence", 0.0)
            mal = status.get("malicious", False)

            status_line = (
                f"[bold cyan]{icon}[/] Phase: [bold]{phase}[/]  "
                f"Threats: [bold]{threats_count}[/]  "
                f"Confidence: [bold]{conf:.1f}%[/]"
            )
            if mal:
                status_line += "  [bold red]⚠ MALICIOUS[/]"

            console.print(status_line)
            time.sleep(2)

    except KeyboardInterrupt:
        console.print("\n[dim]Stopping watcher…[/]")

    finally:
        watcher.stop()
        _release_session_lock(repo_path)

    # Final verdict
    final = watcher.get_status()
    phase = final.get("phase", "unknown")
    is_malicious = final.get("malicious", False)
    confidence = final.get("confidence", 0.0)
    threats = final.get("threats", [])

    if is_malicious:
        verdict_text = Text("\n  MALICIOUS  \n", style="bold white on red", justify="center")
        conf_style = "bold red"
        _show_spider(console, spider, "warning")
    else:
        verdict_text = Text("\n  CLEAN  \n", style="bold white on green", justify="center")
        conf_style = "bold green"
        _show_spider(console, spider, "success")

    console.print(Align.center(Panel.fit(verdict_text, title="Final Verdict", border_style=conf_style.split()[-1])))
    console.print(Align.center(Text(f"Confidence Score: {confidence}%", style=conf_style)))

    if threats:
        behaviors_str = "\n".join([f"[bold red]•[/] {f}" for f in threats])
        print_panel_with_trim(console, behaviors_str, title="[bold]Flagged Behaviors[/]", border_style="red" if threats else "green")

    if phase == "error":
        console.print(f"[bold red]Error:[/] {final.get('error', 'Unknown error')}")

    console.rule(style="dim")


@app.command(name="check")
def check(
    file_or_command: Annotated[str, typer.Argument(help="File path or command to check.")],
    output: Annotated[str, typer.Option(
        "--output", "-o",
        help="Output format: 'report' (Rich console) or 'json'.",
    )] = "report",
    controlled_network: Annotated[bool, typer.Option("--controlled-network", help="Enable controlled network/sinkhole mode (do not fully disconnect eth0).")] = False,
    engine: Annotated[str, typer.Option("--engine", help="Tracing engine: 'strace' or 'ebpf' (default: strace)")] = "strace",
    loader_path: Annotated[str, typer.Option("--loader-path", help="Path to tracetree-loader binary for eBPF engine (default: tracetree-loader)")] = "tracetree-loader",
    non_interactive: Annotated[bool, typer.Option("--non-interactive", help="Non-interactive run: exit non-zero on NEEDS_REVIEW or MALICIOUS.")] = False,
):
    """
    Quick on-demand scan of a specific file or command.

    If a SessionWatcher is already running for the current directory
    (via lockfile), sends the check request to it.  Otherwise starts
    a quick one-off analysis.
    """
    if engine not in ("strace", "ebpf"):
        console.print(f"[bold red]Error:[/] Invalid engine '{engine}'. Must be 'strace' or 'ebpf'.")
        raise typer.Exit(1)

    if engine == "ebpf":
        from sandbox.sandbox import check_ebpf_prerequisites, EbpfUnavailable
        try:
            check_ebpf_prerequisites(loader_path=loader_path)
        except EbpfUnavailable as e:
            console.print(f"\n[bold red]eBPF Unavailable:[/] {e}")
            raise typer.Exit(1)

    check_docker_preflight()

    from mascot.spider import SpiderMascot

    spider = SpiderMascot()
    _show_spider(console, spider, "scanning")

    repo_path = Path.cwd()
    lock_path = _get_session_lock_path(repo_path)

    if lock_path.exists():
        console.print(
            Panel(
                f"[bold cyan]Forwarding check to active session watcher…[/]\n"
                f"Target: [bold]{file_or_command}[/]",
                border_style="cyan",
                expand=False,
            )
        )
        # In a full implementation we'd use IPC (e.g. a Unix socket or
        # a small HTTP endpoint) to send the check to the running watcher.
        # For now, fall through to a one-off scan.
        console.print("[dim italic](IPC not yet implemented — running one-off scan instead)[/]")

    console.print()
    console.print(Panel(
        f"[bold yellow]Quick check:[/] {file_or_command}",
        border_style="yellow",
        expand=False,
    ))

    # One-off analysis
    target_path = Path(file_or_command)
    if not target_path.is_absolute():
        target_path = repo_path / file_or_command

    ext = target_path.suffix.lower()
    if ext == ".dmg":
        target_type = "dmg"
    elif ext in (".exe", ".msi"):
        target_type = "exe"
    elif target_path.name == "requirements.txt":
        target_type = "pip"
    elif target_path.name == "package.json":
        target_type = "npm"
    elif ext in (".sh", ".bash") or (target_path.is_file() and not ext):
        target_type = "shell"
    elif target_path.is_file():
        console.print(
            f"[bold red]Error:[/] '{file_or_command}' is a local {ext} file, which "
            "`twig check` does not execute directly in the sandbox yet."
        )
        console.print(
            "[dim]Refusing to fall back to pip (which would falsely report CLEAN). "
            "Use `twig scan <path>` for static YARA/secret checks.[/]"
        )
        raise typer.Exit(1)
    else:
        target_type = "pip"

    if engine == "ebpf":
        from sandbox.sandbox import EbpfLoaderError, EbpfUnavailable
        try:
            sandbox_res = run_sandbox(
                str(target_path),
                target_type,
                workspace_root=str(repo_path),
                controlled_network=controlled_network,
                engine="ebpf",
                loader_path=loader_path,
            )
        except (EbpfUnavailable, EbpfLoaderError) as e:
            console.print(f"[bold red]Error:[/] eBPF sandbox failed: {e}")
            raise typer.Exit(1)
        if isinstance(sandbox_res, tuple):
            log_path, parsed = sandbox_res
        else:
            log_path = sandbox_res
            parsed = None
        if (
            not parsed
            or not log_path
            or (
                parsed.get("stats", {}).get("container_exit_code") is not None
                and not parsed.get("events")
            )
        ):
            console.print("[bold red]Error:[/] eBPF sandbox failed — no events captured.")
            raise typer.Exit(1)
        from graph.builder import build_cascade_graph
        from ml.detector import detect_anomaly
    else:
        log_path = run_sandbox(str(target_path), target_type, workspace_root=str(repo_path), controlled_network=controlled_network, engine="strace")
        if not log_path or not Path(log_path).exists():
            console.print("[bold red]Error:[/] Sandbox failed — check that Docker is running.")
            raise typer.Exit(1)

        from monitor.parser import parse_strace_log
        from graph.builder import build_cascade_graph
        from ml.detector import detect_anomaly

        parsed = parse_strace_log(log_path)
    graph = build_cascade_graph(parsed)
    if engine == "ebpf":
        from ml.detector import detect_anomaly
        from monitor.verdict import decide
        anom = detect_anomaly(graph, parsed)
        rf_p = anom.ml_probability if hasattr(anom, "ml_probability") else (float(anom[1]) if isinstance(anom, (tuple, list)) and len(anom) > 1 and isinstance(anom[1], (int, float)) else (float(anom) if isinstance(anom, (int, float)) else None))
        verdict = decide(
            parsed,
            graph.get("stats") if graph else {},
            rf_probability=rf_p,
        )
        is_malicious = verdict.is_malicious
        risk_score = float(verdict.risk_score)
        ml_probability = verdict.ml_probability
        reasons = list(verdict.reasons)

        v_state = verdict.state
        if v_state == "MALICIOUS":
            verdict_text = Text("\n  MALICIOUS  \n", style="bold white on red", justify="center")
            conf_style = "bold red"
            spider.set_state("warning")
        elif v_state == "NEEDS_REVIEW":
            verdict_text = Text("\n  NEEDS_REVIEW  \n", style="bold black on yellow", justify="center")
            conf_style = "bold yellow"
            spider.set_state("warning")
        else:
            verdict_text = Text("\n  CLEAN  \n", style="bold white on green", justify="center")
            conf_style = "bold green"
            spider.set_state("success")

        _show_spider(console, spider, spider.state)
        console.print(Align.center(Panel.fit(verdict_text, title="Final Verdict", border_style=conf_style.split()[-1])))

        if verdict.evidence:
            ev_ids = [e.id for e in verdict.evidence]
            console.print(Align.center(Text(f"Hard Evidence IDs: {', '.join(ev_ids)}", style="bold red")))

        if ml_probability is not None:
            console.print(Align.center(Text(f"ML Model Probability (experimental): {ml_probability:.1f}%", style="cyan")))
        console.print(Align.center(Text(f"Rule-based Risk Score: {risk_score:.1f}/100", style=conf_style)))
    else:
        # strace path completely unchanged
        verdict = detect_anomaly(graph, parsed)
        is_malicious = verdict.is_malicious
        risk_score = float(verdict.risk_score if hasattr(verdict, "risk_score") else verdict)
        ml_probability = verdict.ml_probability if hasattr(verdict, "ml_probability") else None
        reasons = list(verdict.reasons) if hasattr(verdict, "reasons") else []

        if is_malicious:
            verdict_text = Text("\n  MALICIOUS  \n", style="bold white on red", justify="center")
            conf_style = "bold red"
            spider.set_state("warning")
        else:
            verdict_text = Text("\n  CLEAN  \n", style="bold white on green", justify="center")
            conf_style = "bold green"
            spider.set_state("success")

        _show_spider(console, spider, spider.state)
        console.print(Align.center(Panel.fit(verdict_text, title="Final Verdict", border_style=conf_style.split()[-1])))
        if ml_probability is not None:
            console.print(Align.center(Text(f"ML Model Probability: {ml_probability:.1f}%", style="cyan")))
        console.print(Align.center(Text(f"Rule-based Risk Score: {risk_score:.1f}/100", style=conf_style)))

    if reasons:
        reasons_str = "\n".join([f"[bold red]•[/] {r}" for r in reasons])
        print_panel_with_trim(console, reasons_str, title="[bold]Verdict Logic / Risk Explanations[/]", border_style="yellow")

    flags = parsed.get("flags", [])
    if flags:
        behaviors_str = "\n".join([f"[bold red]•[/] {f}" for f in flags])
        print_panel_with_trim(console, behaviors_str, title="[bold]Flagged Behaviors[/]", border_style="red")

    console.rule(style="dim")

    if engine == "ebpf":
        is_non_interactive = non_interactive or (not sys.stdout.isatty())
        if is_non_interactive:
            if v_state == "MALICIOUS":
                raise typer.Exit(1)
            elif v_state == "NEEDS_REVIEW":
                raise typer.Exit(2)


@app.command(name="install-hook")
def install_hook_cmd(
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt")
):
    """
    Install the TraceTree shell hook.

    Automatically detects your shell (bash/zsh), copies the hook script
    to ~/.local/share/tracetree/hooks/, and appends a `source` line
    to ~/.bashrc or ~/.zshrc.
    """
    hooks_dir = Path(__file__).parent / "hooks"
    install_script = hooks_dir / "install_hook.py"

    if not install_script.exists():
        console.print(f"[bold red]Error:[/] Install script not found at {install_script}")
        raise typer.Exit(1)

    # Run the Python installer in-process
    sys.path.insert(0, str(hooks_dir))
    try:
        from install_hook import install_hook as _do_install
        ok = _do_install(yes=yes)
        if not ok:
            raise typer.Exit(1)
    except Exception as exc:
        console.print(f"[bold red]Install failed:[/] {exc}")
        raise typer.Exit(1)


@app.command(name="uninstall-hook")
def uninstall_hook_cmd(
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt")
):
    """
    Uninstall the TraceTree shell hook.
    """
    hooks_dir = Path(__file__).parent / "hooks"
    sys.path.insert(0, str(hooks_dir))
    try:
        from install_hook import uninstall_hook as _do_uninstall
        ok = _do_uninstall(yes=yes)
        if not ok:
            raise typer.Exit(1)
    except Exception as exc:
        console.print(f"[bold red]Uninstall failed:[/] {exc}")
        raise typer.Exit(1)


@app.command(name="diff")
def diff_cmd(
    target_a: str = typer.Argument(..., help="Baseline package name or file."),
    target_b: str = typer.Argument(..., help="Candidate package name or file to compare against baseline."),
    type_a: str = typer.Option(None, "--type-a", help="Force type for baseline (pip/npm/dmg/exe)."),
    type_b: str = typer.Option(None, "--type-b", help="Force type for candidate (pip/npm/dmg/exe)."),
):
    """
    Compare the behavioral analysis of two packages.

    Runs both targets through the sandbox pipeline and produces a
    behavioral diff highlighting added/removed syscalls, network
    destinations, file accesses, and signature matches.
    """
    check_docker_preflight()

    type_a = type_a or determine_target_type(target_a)
    type_b = type_b or determine_target_type(target_b)

    console.print(Panel.fit(
        f"[bold cyan]TraceTree Behavioral Diff[/]\n"
        f"Baseline: [bold yellow]{target_a}[/] ({type_a})\n"
        f"Candidate: [bold yellow]{target_b}[/] ({type_b})",
        border_style="cyan",
    ))
    console.print()

    from monitor.diff import diff_analysis

    # Analyze baseline
    console.print(Panel("[bold magenta]Analyzing baseline...[/]", border_style="magenta", expand=False))
    with Progress(
        SpinnerColumn("dots2", style="cyan"),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=False,
    ) as progress:
        result_a = _run_analysis_for_diff(target_a, type_a, progress, console, workspace_root=str(Path.cwd()))

    if not result_a.get("graph_data"):
        console.print("[bold red]Error:[/] Baseline analysis failed.")
        raise typer.Exit(1)

    # Analyze candidate
    console.print("\n")
    console.print(Panel("[bold magenta]Analyzing candidate...[/]", border_style="magenta", expand=False))
    with Progress(
        SpinnerColumn("dots2", style="cyan"),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=False,
    ) as progress:
        result_b = _run_analysis_for_diff(target_b, type_b, progress, console, workspace_root=str(Path.cwd()))

    if not result_b.get("graph_data"):
        console.print("[bold red]Error:[/] Candidate analysis failed.")
        raise typer.Exit(1)

    # Compute diff
    console.print("\n")
    console.print(Panel("[bold yellow]Computing behavioral diff...[/]", border_style="yellow", expand=False))

    diff = diff_analysis(result_a, result_b, label_a=target_a, label_b=target_b)

    # Display diff
    console.print("\n")
    console.print(Panel(diff["summary"], border_style="red" if diff["verdict"] == "suspicious" else "yellow" if diff["verdict"] == "divergent" else "green", expand=False))

    console.print(f"[dim]N-gram similarity: [bold]{diff['ngram_similarity']:.4f}[/][/dim]")
    console.print()

    if diff["details"]:
        detail_lines = []
        for d in diff["details"]:
            detail_lines.append(d)
        console.print(Panel(
            "\n".join(detail_lines),
            title="[bold]Diff Observations[/]",
            border_style="cyan",
            expand=False,
        ))

    # Show severity comparison
    sev = diff["severity_diff"]
    sev_text = (
        f"[dim]Total severity:[/] {sev['total_a']:.1f} → {sev['total_b']:.1f}  "
        f"[dim]| Max severity:[/] {sev['max_a']:.1f} → {sev['max_b']:.1f}"
    )
    console.print(Panel(sev_text, title="[bold]Severity Comparison[/]", border_style="magenta", expand=False))

    console.rule(style="dim")


@app.command(name="scan")
def scan_cmd(
    path: str = typer.Argument(".", help="File or directory to scan for secrets."),
    exit_code: bool = typer.Option(True, "--exit-code/--no-exit-code", help="Return non-zero exit code if secrets found."),
    ai: bool = typer.Option(False, "--ai", help="Use AI to verify findings with contextual analysis."),
    show_all: bool = typer.Option(False, "--all", "-a", help="Display all findings without truncation."),
    output_json: bool = typer.Option(False, "--json", help="Output findings as JSON."),
):
    """
    Security Guardian: Scan for hardcoded secrets and malicious patterns.
    
    Checks for API keys (NVIDIA, OpenAI, AWS), high-entropy strings, 
    'print/console.log' calls, and malicious code injections.
    
    Use --ai to perform deep contextual analysis using OpenRouter, OpenAI, Claude, or Ollama.
    """
    import json
    from monitor.scanner import scan_directory, scan_file_for_secrets
    from rich.table import Table

    scan_path = Path(path)
    if not scan_path.exists():
        console.print(f"[bold red]Error:[/] Path not found: {path}")
        raise typer.Exit(1)

    if not output_json:
        console.print(Panel.fit(
            f"[bold cyan]TraceTree Security Guardian {'[AI-ENHANCED]' if ai else ''}[/]\n"
            f"Scanning: [bold yellow]{scan_path.resolve()}[/]",
            border_style="cyan"
        ))

    findings = []
    if scan_path.is_file():
        if "monitor" in scan_path.parts:
            if not output_json:
                console.print("\n[bold green]✔ Skipping monitor system file (self-scan exclusion).[/]\n")
            return
        for f in scan_file_for_secrets(scan_path):
            f["file_path"] = str(scan_path)
            findings.append(f)
    else:
        if output_json:
            findings = scan_directory(scan_path)
        else:
            with Progress(
                SpinnerColumn("dots2", style="cyan"),
                TextColumn("[progress.description]{task.description}"),
                console=console,
                transient=True,
            ) as progress:
                progress.add_task("Scanning files...", total=None)
                findings = scan_directory(scan_path)

    if not findings:
        if output_json:
            console.print("[]")
        else:
            console.print("\n[bold green]✔ No issues detected.[/]\n")
        return

    # ── AI Assisted Verification ──
    if ai:
        from monitor.ai_analyzer import analyze_finding_with_ai, get_file_context, ensure_ai_ready
        
        # Interactively ensure the AI engine is ready (OpenRouter, OpenAI, Claude, or Ollama)
        if not ensure_ai_ready():
            console.print("[bold yellow]⚠ AI setup incomplete or cancelled. Skipping AI verification.[/]")
            ai = False
        else:
            console.print(f"[bold magenta]🧠 AI Reviewing {len(findings)} potential hit(s) for false positives...[/]")
            verified_findings = []
            
            with Progress(
                SpinnerColumn("dots", style="magenta"),
                TextColumn("[progress.description]{task.description}"),
                console=console,
                transient=False,
            ) as progress:
                for f in findings:
                    fname = Path(f['file_path']).name
                    task = progress.add_task(f"Auditing: [dim]{fname}:{f['line_number']}[/]", total=None)
                    
                    context = get_file_context(Path(f["file_path"]), f["line_number"])
                    ai_result = analyze_finding_with_ai(
                        file_path=f["file_path"],
                        line_number=f["line_number"],
                        finding_type=f["type"],
                        rule_name=f["rule_name"],
                        content=f["content"],
                        full_context=context
                    )
                    
                    if "error" in ai_result:
                        f["ai_reason"] = f"AI Verification Failed: {ai_result['error']}"
                        f["ai_severity"] = 5 # Default medium
                        verified_findings.append(f)
                        progress.update(task, description=f"[bold yellow]⚠ UNVERIFIED:[/] [dim]{fname}[/]")
                    elif ai_result.get("is_vulnerable"):
                        f["ai_reason"] = ai_result.get("reason", "No reason provided")
                        f["ai_severity"] = ai_result.get("severity", 5)
                        verified_findings.append(f)
                        progress.update(task, description=f"[bold red]✖ CONFIRMED:[/] [dim]{fname}[/]")
                    else:
                        progress.update(task, description=f"[bold green]✔ DISMISSED:[/] [dim]{fname} (False Positive)[/]")
            
            findings = verified_findings

    if not findings:
        if output_json:
            console.print("[]")
        else:
            console.print("\n[bold green]✔ AI verified all hits as false positives (or no hits found). Project is CLEAN.[/]\n")
        return

    if output_json:
        console.print(json.dumps(findings, indent=2))
        if exit_code:
            raise typer.Exit(1)
        return

    # Display findings
    table = Table(
        title="[bold red]Security Findings Report[/]",
        show_header=True,
        header_style="bold magenta",
        expand=True,
    )
    table.add_column("File", style="dim", ratio=3, overflow="ellipsis", no_wrap=True)
    table.add_column("Line", justify="right", no_wrap=True)
    table.add_column("Type", style="bold", no_wrap=True)
    table.add_column("Rule", style="yellow", ratio=2, overflow="ellipsis", no_wrap=True)
    if ai:
        table.add_column("AI Reasoning (The 'Why')", style="italic cyan", ratio=4, overflow="ellipsis")
    else:
        table.add_column("Content (Partial)", ratio=4, overflow="ellipsis")

    display_limit = len(findings) if show_all else 30
    displayed_findings = findings[:display_limit]

    for f in displayed_findings:
        if ai and "ai_reason" in f:
            display_content = f.get("ai_reason", "")
            type_color = "red" if f.get("ai_severity", 0) >= 7 else "yellow"
        else:
            display_content = f["content"][:60] + "..." if len(f["content"]) > 60 else f["content"]
            if f["type"] == "secret":
                type_color = "red"
            elif f["type"] == "malicious":
                type_color = "bold red"
            else:
                type_color = "yellow"
        
        table.add_row(
            f["file_path"],
            str(f["line_number"]),
            f"[{type_color}]{f['type'].upper()}[/]",
            f"[{type_color}]{f['rule_name']}[/]" if f["type"] == "malicious" else f["rule_name"],
            display_content
        )

    console.print("\n")
    console.print(table)

    if len(findings) > display_limit:
        snipped_count = len(findings) - display_limit
        console.print(
            f"\n[dim yellow]... and {snipped_count} more finding(s) snipped. "
            f"Use [bold]--all[/] to display all records or [bold]--json[/] for full output.[/dim yellow]"
        )

    console.print(f"\n[bold red]✖ Found {len(findings)} verified security issue(s).[/]")
    
    if exit_code:
        raise typer.Exit(1)


# ------------------------------------------------------------------ #
#  Standalone entry-point wrappers for console_scripts
#  These create dedicated Typer apps so `cascade-watch <args>` works
#  as a top-level command instead of `cascade-analyze watch <args>`.
# ------------------------------------------------------------------ #

scan_app = typer.Typer(
    name="cascade-scan",
    help="Secret Guardian: Scan for hardcoded secrets and risky debug logging.",
)

@scan_app.command()
def _scan_cmd(
    path: str = typer.Argument(".", help="File or directory to scan for secrets."),
    exit_code: bool = typer.Option(True, "--exit-code/--no-exit-code", help="Return non-zero exit code if secrets found."),
    ai: bool = typer.Option(False, "--ai", help="Use AI to verify findings with contextual analysis."),
    show_all: bool = typer.Option(False, "--all", "-a", help="Display all findings without truncation."),
    output_json: bool = typer.Option(False, "--json", help="Output findings as JSON."),
):
    """Security Guardian: Scan for hardcoded secrets and malicious patterns."""
    scan_cmd(path=path, exit_code=exit_code, ai=ai, show_all=show_all, output_json=output_json)

watch_app = typer.Typer(
    name="cascade-watch",
    help="Run the TraceTree session guardian on a repository.",
)

@watch_app.command()
def _watch_cmd(
    repo: str = typer.Argument(..., help="Local repo path or Git URL to watch."),
    check: str = typer.Option(None, "--check", "-c", help="On-demand deep scan of a specific file or command."),
    output: str = typer.Option("report", "--output", "-o", help="Output format: 'report' or 'json'."),
):
    """Run the TraceTree session guardian on a repository."""
    watch(repo=repo, check=check, output=output)


check_cli = typer.Typer(
    name="cascade-check",
    help="Quick on-demand scan of a specific file or command.",
)

@check_cli.command()
def _check_cmd(
    file_or_command: str = typer.Argument(..., help="File path or command to check."),
    output: str = typer.Option("report", "--output", "-o", help="Output format: 'report' or 'json'."),
):
    """Quick on-demand scan of a specific file or command."""
    check(file_or_command=file_or_command, output=output)


install_hook_cli = typer.Typer(
    name="cascade-install-hook",
    help="Install the TraceTree shell hook.",
)

@install_hook_cli.command()
def _install_hook_cmd(
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt")
):
    """Install the TraceTree shell hook."""
    install_hook_cmd(yes=yes)


uninstall_hook_cli = typer.Typer(
    name="cascade-uninstall-hook",
    help="Uninstall the TraceTree shell hook.",
)

@uninstall_hook_cli.command()
def _uninstall_hook_cmd(
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt")
):
    """Uninstall the TraceTree shell hook."""
    uninstall_hook_cmd(yes=yes)


_LLM_SETUP_PRESETS = {
    "openai": {
        "label": "OpenAI",
        "key": "OPENAI_API_KEY",
        "base": "OPENAI_BASE_URL",
        "model": "OPENAI_MODEL",
        "base_url": "https://api.openai.com/v1",
    },
    "claude": {
        "label": "Anthropic",
        "key": "ANTHROPIC_API_KEY",
        "base": "ANTHROPIC_BASE_URL",
        "model": "ANTHROPIC_MODEL",
        "base_url": "https://api.anthropic.com",
    },
    "openrouter": {
        "label": "OpenRouter",
        "key": "OPENROUTER_API_KEY",
        "base": "OPENROUTER_BASE_URL",
        "model": "OPENROUTER_MODEL",
        "base_url": "https://openrouter.ai/api/v1",
    },
}


def _ensure_node_workspace(npm_path: str, workspace: Path, binary: str, label: str, install_dependencies: bool) -> bool:
    if (workspace / "node_modules" / ".bin" / binary).exists():
        return True
    if not install_dependencies:
        console.print(f"[bold red]✖ {label} dependencies are missing.[/] Run [bold]npm install[/] in [cyan]{workspace.name}/[/] or run [bold]twig dashboard[/] to install them automatically.")
        return False
    console.print(f"[cyan]Installing {label} dependencies (first run only)...[/]")
    command = [npm_path, "ci"] if (workspace / "package-lock.json").exists() else [npm_path, "install"]
    result = subprocess.run(command, cwd=str(workspace))
    if result.returncode != 0 or not (workspace / "node_modules" / ".bin" / binary).exists():
        console.print(Panel(
            f"TraceTree could not install {label} dependencies.\n\nRun [bold]cd {workspace.name} && npm install[/] and retry.",
            title="[bold red]Dashboard setup failed[/]", border_style="red", expand=False,
        ))
        return False
    return True


def _ensure_orchestrator_native_modules(npm_path: str, node_path: str, workspace: Path, install_dependencies: bool) -> bool:
    """Make sure better-sqlite3 was built for the active Node.js ABI."""
    # Requiring better-sqlite3 alone does not necessarily dlopen its native
    # binding. Constructing an in-memory database does, so this catches ABI
    # mismatches before the dashboard launches its orchestrator process.
    probe = "const Database=require('better-sqlite3'); const db=new Database(':memory:'); db.close()"
    check = subprocess.run(
        [node_path, "-e", probe],
        cwd=str(workspace),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if check.returncode == 0:
        return True
    if not install_dependencies:
        console.print(
            "[bold red]✖ The orchestrator native dependency was built for a different Node.js version.[/] "
            "Run [bold]npm rebuild better-sqlite3[/] in [cyan]orchestrator/[/], or run [bold]twig dashboard[/] to repair it automatically."
        )
        return False
    console.print("[cyan]Rebuilding the orchestrator native dependency for this Node.js version...[/]")
    rebuild = subprocess.run([npm_path, "rebuild", "better-sqlite3"], cwd=str(workspace))
    if rebuild.returncode == 0:
        check = subprocess.run(
            [node_path, "-e", probe],
            cwd=str(workspace),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    if rebuild.returncode != 0 or check.returncode != 0:
        console.print(Panel(
            "TraceTree could not rebuild the orchestrator database module for this Node.js version.\n\n"
            "Run [bold]cd orchestrator && npm install[/], then retry [bold]twig dashboard[/].",
            title="[bold red]Orchestrator dependency mismatch[/]", border_style="red", expand=False,
        ))
        return False
    return True


def _dashboard_preflight(project_root: Path, install_dependencies: bool) -> bool:
    npm_path = shutil.which("npm")
    node_path = shutil.which("node")
    if not npm_path or not node_path:
        console.print(Panel(
            "TraceTree Workbench requires Node.js 18 or newer and npm. Install Node.js, then run [bold]twig dashboard[/] again.",
            title="[bold red]Node.js required[/]", border_style="red", expand=False,
        ))
        return False
    version = subprocess.run([node_path, "--version"], capture_output=True, text=True)
    match = re.search(r"v(\d+)", version.stdout)
    if version.returncode != 0 or not match or int(match.group(1)) < 18:
        console.print(Panel(
            f"Found Node.js {version.stdout.strip() or 'unknown'}. TraceTree Workbench requires Node.js 18 or newer.",
            title="[bold red]Unsupported Node.js version[/]", border_style="red", expand=False,
        ))
        return False
    frontend_ok = _ensure_node_workspace(npm_path, project_root / "frontend", "next", "frontend", install_dependencies)
    orchestrator_ok = _ensure_node_workspace(npm_path, project_root / "orchestrator", "tsx", "orchestrator", install_dependencies)
    native_ok = orchestrator_ok and _ensure_orchestrator_native_modules(
        npm_path, node_path, project_root / "orchestrator", install_dependencies
    )
    if not (frontend_ok and orchestrator_ok and native_ok):
        return False
    docker_ok = subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0 if shutil.which("docker") else False
    if not docker_ok:
        console.print("[yellow]⚠ Docker is not available. The dashboard can open, but sandbox scans will not run until Docker is started.[/]")
    return True


def _llm_setup_status(project_root: Path) -> Tuple[Optional[str], bool]:
    """Return configured provider and whether its required local values exist.

    Values are intentionally never logged: this only checks whether the expected
    names are present in the ignored root .env file.
    """
    env_path = project_root / ".env"
    values: Dict[str, str] = {}
    if env_path.exists():
        for line in env_path.read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
    provider = (os.getenv("LLM_PROVIDER") or values.get("LLM_PROVIDER", "")).lower() or None
    if provider not in _LLM_SETUP_PRESETS:
        return provider, provider in ("mock", "ollama")
    preset = _LLM_SETUP_PRESETS[provider]
    return provider, bool(
        (os.getenv(preset["key"]) or values.get(preset["key"]))
        and (os.getenv(preset["model"]) or values.get(preset["model"]))
        and (os.getenv(preset["base"]) or values.get(preset["base"]))
    )


@app.command(name="setup")
def setup_cmd():
    """Launch the guided browser setup for a first-time user."""
    launch_dashboard(force_setup=True)


def launch_dashboard(check_only: bool = False, force_setup: bool = False):
    """
    Orchestrate and run both the API backend and the Frontend Next.js client concurrently.
    """
    import signal
    import threading
    import shutil
    import subprocess
    
    project_root = Path(__file__).resolve().parent
    frontend_dir = project_root / "frontend"
    
    if not _dashboard_preflight(project_root, install_dependencies=not check_only):
        raise typer.Exit(1)
    if check_only:
        console.print("[green]✔ Dashboard preflight passed. Run [bold]twig dashboard[/] to launch it.[/]")
        return

    console.print("[cyan]Starting TraceTree Services...[/]\n")
    
    api_proc = None
    frontend_proc = None
    orch_proc = None
    threads = []
    
    def cleanup(sig=None, frame=None):
        console.print("\n[yellow]Stopping services gracefully...[/]")
        for proc, name in [(api_proc, "API Engine"), (frontend_proc, "Frontend Client"), (orch_proc, "Orchestrator")]:
            if proc and proc.poll() is None:
                console.print(f"[dim]Terminating {name}...[/]")
                try:
                    if platform.system().lower() == "windows":
                        proc.terminate()
                    else:
                        proc.send_signal(signal.SIGINT)
                        try:
                            proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                except Exception:
                    pass
        console.print("[green]✔ Services stopped successfully.[/]")
        sys.exit(0)

    # Register signals for graceful termination
    signal.signal(signal.SIGINT, cleanup)
    signal.signal(signal.SIGTERM, cleanup)
    
    def stream_output(pipe, prefix, color):
        try:
            for line in iter(pipe.readline, ''):
                if not line:
                    break
                line_str = line.strip()
                if line_str:
                    console.print(f"[{color}]{prefix}[/] {line_str}")
        except Exception:
            pass

    # Determine API port — auto-advance if occupied
    api_port_str = os.environ.get("TRACETREE_API_PORT", "8000")
    try:
        api_port = int(api_port_str)
    except ValueError:
        api_port = 8000

    def _find_free_port(start: int, max_attempts: int = 20) -> int:
        for p in range(start, start + max_attempts):
            if not _is_port_in_use(p):
                return p
        return start

    original_api_port = api_port
    api_port = _find_free_port(api_port)
    if api_port != original_api_port:
        console.print(f"[yellow]Port {original_api_port} in use — using {api_port} for API Gateway.[/]")

    # Determine frontend port — auto-advance if occupied
    frontend_port = _find_free_port(3001)

    # Write dashboard session_start so Live view starts fresh each open
    import json as _json
    import datetime as _dt
    state_dir = project_root / ".tracetree"
    state_dir.mkdir(parents=True, exist_ok=True)
    setup_exit_marker = state_dir / "setup-exit"
    if force_setup:
        setup_exit_marker.unlink(missing_ok=True)
    setup_env_path = project_root / ".env"
    setup_env_mtime = setup_env_path.stat().st_mtime_ns if setup_env_path.exists() else None
    session_start_ts = _dt.datetime.now(_dt.timezone.utc).isoformat()
    try:
        with open(state_dir / "state.json", "w") as _sf:
            _json.dump({"session_start": session_start_ts}, _sf)
    except Exception:
        pass

    try:
        # Start API server (Uvicorn)
        # We prefer the virtual environment's Python if it exists, to ensure uvicorn is available
        python_exe = sys.executable
        if "venv" not in python_exe:
            venv_python314 = project_root / "venv" / "bin" / "python3.14"
            venv_python = project_root / "venv" / "bin" / ("python.exe" if platform.system().lower() == "windows" else "python3")
            if venv_python314.exists():
                python_exe = str(venv_python314)
            elif venv_python.exists():
                python_exe = str(venv_python)
            
        api_cmd = [python_exe, "-m", "uvicorn", "api.main:app", "--host", "127.0.0.1", "--port", str(api_port)]
        api_env = os.environ.copy()
        cors_origins = ",".join([
            f"http://localhost:{frontend_port}",
            f"http://127.0.0.1:{frontend_port}",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        ])
        api_env["TRACETREE_CORS_ORIGINS"] = cors_origins
        api_proc = subprocess.Popen(
            api_cmd,
            env=api_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1
        )
        
        # Start Orchestrator server. Dependencies were validated before any
        # process was launched, so a fresh clone fails clearly instead of
        # taking the whole dashboard down mid-boot.
        orchestrator_dir = project_root / "orchestrator"
        npm_path = shutil.which("npm") or "npm"
        # Use the same runtime that preflight used to validate better-sqlite3.
        # Invoking the tsx shim directly re-runs its /usr/bin/env node shebang,
        # which can select a different nvm/Homebrew Node and break native ABI.
        node_path = shutil.which("node") or "node"
        tsx_path = str(orchestrator_dir / "node_modules" / ".bin" / "tsx")
        orch_cmd = [node_path, tsx_path, "src/server.ts"]
        def build_orchestrator_env():
            env = os.environ.copy()
            env["PYTHON_PATH"] = python_exe
            env["DOTENV_CONFIG_PATH"] = str(project_root / ".env")
            configured_provider, provider_ready = _llm_setup_status(project_root)
            if configured_provider in _LLM_SETUP_PRESETS and not provider_ready:
                console.print(Panel(
                    f"[yellow]{_LLM_SETUP_PRESETS[configured_provider]['label']} is selected but its local key, base URL, or model is incomplete.[/]\n\n"
                    "Starting the Workbench in local mock mode so the setup screen remains available. Complete the browser setup or run [bold]twig setup[/].",
                    title="[bold yellow]LLM setup needed[/]", border_style="yellow", expand=False,
                ))
                env["LLM_PROVIDER"] = "mock"
            elif configured_provider is None:
                console.print("[dim]No cloud LLM is configured. Starting the Workbench in local mock mode; complete setup when the browser opens.[/]")
            elif configured_provider not in _LLM_SETUP_PRESETS and configured_provider not in ("mock", "ollama"):
                console.print(Panel(
                    f"[yellow]Unknown LLM_PROVIDER value: {configured_provider}.[/]\n\nStarting in local mock mode. Choose OpenAI, Anthropic, OpenRouter, or Ollama in setup.",
                    title="[bold yellow]LLM setup needed[/]", border_style="yellow", expand=False,
                ))
                env["LLM_PROVIDER"] = "mock"
            return env

        orch_env = build_orchestrator_env()
        orch_proc = subprocess.Popen(
            orch_cmd,
            env=orch_env,
            cwd=str(orchestrator_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1
        )
        
        # Start Frontend server (Next.js via npm run dev)
        frontend_cmd = [npm_path, "run", "dev", "--", "-p", str(frontend_port)]
        frontend_env = os.environ.copy()
        # The API port can advance when 8000 is busy. Pass the actual local
        # endpoint to the setup wizard instead of making it guess port 8000.
        frontend_env["NEXT_PUBLIC_TRACETREE_API_URL"] = f"http://127.0.0.1:{api_port}"
        frontend_proc = subprocess.Popen(
            frontend_cmd,
            env=frontend_env,
            cwd=str(frontend_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1
        )
        
        # Start logging threads
        t1 = threading.Thread(target=stream_output, args=(api_proc.stdout, "API Engine  ", "#FF8C00"), daemon=True)
        t2 = threading.Thread(target=stream_output, args=(frontend_proc.stdout, "Frontend    ", "#8A2BE2"), daemon=True)
        t3 = threading.Thread(target=stream_output, args=(orch_proc.stdout, "Orchestrator", "#00FFFF"), daemon=True)
        t1.start()
        t2.start()
        t3.start()
        threads.extend([t1, t2, t3])
        
    except Exception as e:
        console.print(f"[bold red]Failed to start processes:[/] {e}")
        cleanup()
        raise typer.Exit(1)
        
    # Wait for a brief moment to let servers initialize
    time.sleep(3)
    
    # Do not advertise a URL when a child service already exited. The relevant
    # process output has been streamed above; this adds an actionable summary.
    stopped = [name for proc, name in [(api_proc, "API Engine"), (frontend_proc, "Frontend Client"), (orch_proc, "Orchestrator")] if proc.poll() is not None]
    if stopped:
        console.print(Panel(
            f"{' and '.join(stopped)} stopped during startup.\n\nRun [bold]twig dashboard --check[/] for dependency diagnostics. If this is a provider configuration issue, run [bold]twig setup[/] or complete the browser setup screen after starting in local mock mode.",
            title="[bold red]Dashboard did not start[/]", border_style="red", expand=False,
        ))
        cleanup()
        return

    # Print the beautiful URL Panel
    url = f"http://localhost:{frontend_port}{'?setup=1' if force_setup else ''}"
    orch_url = "http://localhost:3000"
    api_url = f"http://127.0.0.1:{api_port}"
    
    panel_content = (
        f"[bold green]🚀 TraceTree Dashboard is active![/]\n\n"
        f"  [bold]Web Client (GUI):[/]  [underline cyan]{url}[/]\n"
        f"  [bold]Orchestrator WS:[/]   [underline cyan]{orch_url}[/]\n"
        f"  [bold]API Gateway:[/]       [underline cyan]{api_url}[/]\n\n"
        f"[dim]Press Ctrl+C to stop all services and return to shell.[/]"
    )
    console.print(Panel(panel_content, border_style="bold green", expand=False))
    
    # Auto-open browser
    import webbrowser
    try:
        webbrowser.open(url)
    except Exception:
        pass
    # Spawn the interactive prompt thread in the background
    def prompt_loop():
        # Give some time for startup logs to settle
        time.sleep(2)
        while True:
            try:
                target = console.input("\n[bold yellow]Enter target path/package to analyze (or press Ctrl+C to exit): [/]")
                target = target.strip()
                if not target:
                    continue
                console.print(f"[cyan]Spawning scan for [bold]{target}[/] in GUI mode...[/]")
                
                python_exe = sys.executable
                if "venv" not in python_exe:
                    venv_python314 = project_root / "venv" / "bin" / "python3.14"
                    venv_python = project_root / "venv" / "bin" / ("python.exe" if platform.system().lower() == "windows" else "python3")
                    if venv_python314.exists():
                        python_exe = str(venv_python314)
                    elif venv_python.exists():
                        python_exe = str(venv_python)
                
                # Spawn a background process running 'python3 cli.py analyze <target> --gui'
                subprocess.Popen(
                    [python_exe, "cli.py", "analyze", target, "--gui"],
                    env=os.environ,
                    cwd=str(project_root)
                )
            except (KeyboardInterrupt, SystemExit):
                break
            except EOFError:
                # Stdin is not active/available (e.g. running in background task)
                time.sleep(10)
                continue
            except Exception as e:
                console.print(f"[bold red]Prompt thread error: {e}[/]")
                break

    prompt_thread = threading.Thread(target=prompt_loop, daemon=True)
    prompt_thread.start()

    # Keep the main thread alive and monitor processes
    try:
        while True:
            # Check if any process crashed
            if api_proc.poll() is not None:
                console.print("[bold red]❌ API Engine stopped unexpectedly.[/]")
                break
            if frontend_proc.poll() is not None:
                console.print("[bold red]❌ Frontend Client stopped unexpectedly.[/]")
                break
            if orch_proc.poll() is not None:
                console.print("[bold red]❌ Orchestrator stopped unexpectedly.[/]")
                break
            if force_setup and setup_exit_marker.exists():
                console.print("[green]Setup saved. Closing temporary setup services.[/]")
                break
            if force_setup:
                current_mtime = setup_env_path.stat().st_mtime_ns if setup_env_path.exists() else None
                if current_mtime != setup_env_mtime:
                    setup_env_mtime = current_mtime
                    console.print("[cyan]Configuration saved — reloading the AI provider…[/]")
                    orch_proc.send_signal(signal.SIGINT)
                    try:
                        orch_proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        orch_proc.kill()
                    orch_proc = subprocess.Popen(
                        orch_cmd,
                        env=build_orchestrator_env(),
                        cwd=str(orchestrator_dir),
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        bufsize=1,
                    )
                    reload_thread = threading.Thread(target=stream_output, args=(orch_proc.stdout, "Orchestrator", "#00FFFF"), daemon=True)
                    reload_thread.start()
                    threads.append(reload_thread)
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        cleanup()


@app.command(name="dashboard")
def dashboard_cmd(check: bool = typer.Option(False, "--check", help="Validate Node, frontend, orchestrator, and Docker prerequisites without starting services.")):
    """Launch the TraceTree local web dashboard."""
    launch_dashboard(check_only=check)


dashboard_cli = typer.Typer(
    name="cascade-dashboard",
    help="Unified dashboard launcher.",
)

@dashboard_cli.command()
def _dashboard_cmd(check: bool = typer.Option(False, "--check", help="Validate prerequisites without starting services.")):
    """Launch the TraceTree local web dashboard."""
    launch_dashboard(check_only=check)


# ------------------------------------------------------------------ #
#  cascade-cve-sync — CVE threat intelligence sync + AI parsing
#  Separate from cascade-train (which trains the RF ML model).
# ------------------------------------------------------------------ #

cve_sync_cli = typer.Typer(
    name="cascade-cve-sync",
    help="Sync CVE threat intelligence (NVD, CISA KEV, OSV) and parse with AI.",
)


@cve_sync_cli.command()
def _cve_sync_cmd(
    nvd_key: str = typer.Option(
        None,
        "--nvd-key",
        envvar="NVD_API_KEY",
        help="NVD API key (optional). Get one at nvd.nist.gov/developers/request-an-api-key",
    ),
    no_ai: bool = typer.Option(False, "--no-ai", help="Skip AI parsing — store raw CVEs only."),
    force: bool = typer.Option(False, "--force", "-f", help="Force sync even if <24h since last sync."),
):
    """
    Sync global CVE threat intelligence and parse with AI.

    Fetches from NVD API v2, CISA Known Exploited Vulnerabilities, and OSV.dev.
    Sends relevant CVEs to Ollama (qwen2.5-coder) to extract behavioral indicators.
    Stores results in .tracetree/cve_audit/cve_audit_trail.json.

    The audit trail is automatically consulted during twig analyze, twig watch,
    and twig check to surface CVEs relevant to the scanned target.

    API key guide:
      NVD:      https://nvd.nist.gov/developers/request-an-api-key  (optional, 10x rate limit)
      CISA KEV: no key needed
      OSV.dev:  no key needed

    Run once manually or let twig auto-trigger it every 24 hours.
    """
    from monitor.cve_sync import sync_cves, check_needs_sync, load_audit_trail

    if not force and not check_needs_sync():
        trail = load_audit_trail()
        console.print(Panel(
            f"[bold green]✔ CVE trail is up to date.[/]\n"
            f"Last sync: [dim]{trail.get('last_sync', 'unknown')}[/]\n"
            f"Total CVEs tracked: [bold]{trail.get('total_count', 0)}[/]\n\n"
            f"[dim]Run with --force to sync anyway.[/]",
            title="[bold]CVE Sync Status[/]",
            border_style="green",
            expand=False,
        ))
        return

    console.print(Panel.fit(
        "[bold cyan]TraceTree CVE Threat Intelligence Sync[/]\n"
        "Sources: NVD API v2 · CISA KEV · OSV.dev (PyPI + npm)\n\n"
        "[dim]API Keys (set as env vars or pass via --nvd-key):[/]\n"
        "[dim]  NVD_API_KEY — nvd.nist.gov/developers/request-an-api-key (optional)[/]\n"
        "[dim]  CISA KEV and OSV.dev require no key.[/]",
        border_style="cyan",
    ))
    console.print()

    progress_messages: list = []

    with Progress(
        SpinnerColumn("dots2", style="cyan"),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=False,
    ) as progress:
        task = progress.add_task("[yellow]Initialising CVE sync...", total=None)

        def on_progress(msg: str) -> None:
            progress.update(task, description=f"[yellow]{msg}[/]")
            progress_messages.append(msg)

        try:
            trail = sync_cves(
                nvd_api_key=nvd_key,
                use_ai=not no_ai,
                on_progress=on_progress,
            )
            progress.update(task, description="[bold green]✔ Sync complete![/]")
        except Exception as e:
            progress.update(task, description=f"[bold red]✖ Sync failed: {e}[/]")
            console.print(f"\n[bold red]Error:[/] {e}")
            raise typer.Exit(1)

    # Count new CVEs from progress messages
    new_count = 0
    for msg in progress_messages:
        if "new CVEs added" in msg:
            try:
                new_count = int(msg.split("new CVEs added")[0].strip().split()[-1])
            except Exception:
                pass

    console.print("\n")
    console.print(Panel(
        f"[bold green]✅ CVE Threat Intelligence Updated![/]\n\n"
        f"New CVEs added this sync:  [bold]{new_count}[/]\n"
        f"Total CVEs in audit trail: [bold]{trail.get('total_count', 0)}[/]\n"
        f"Last sync:                 [dim]{trail.get('last_sync', 'just now')}[/]\n\n"
        f"[dim]Audit trail → .tracetree/cve_audit/cve_audit_trail.json[/]\n"
        f"[dim]Next auto-sync triggers in 24 hours via twig.[/]\n\n"
        f"[bold yellow]API Key Guide:[/]\n"
        f"  NVD (10x rate limit): [cyan]nvd.nist.gov/developers/request-an-api-key[/]\n"
        f"  Set as: [cyan]export NVD_API_KEY=your-key-here[/]\n"
        f"  CISA KEV & OSV.dev: no key needed",
        title="[bold green]🛡️ CVE Training Complete[/]",
        border_style="green",
        expand=False,
    ))


@app.command(name="audit")
def privacy_audit(
    app_target: str = typer.Argument(
        "com.ahmad.macface",
        help="Path to .app bundle, binary, or bundle identifier (e.g. /Applications/Target.app or com.target.app)",
    ),
    goal: str = typer.Option(
        "Locate settings, audit privacy toggles, and test local generation",
        "--goal", "-g",
        help="High-level exploration mission for the AI agent",
    ),
    max_steps: int = typer.Option(
        15,
        "--max-steps",
        help="Maximum total UI actions to explore",
    ),
    cdp_port: Optional[int] = typer.Option(
        None,
        "--cdp-port",
        help="Port for Electron Chrome DevTools Protocol (e.g. 9222)",
    ),
    output: str = typer.Option(
        "report",
        "--output", "-o",
        help="Output format: 'report' (Rich console) or 'json'",
    ),
    mock: bool = typer.Option(
        False,
        "--mock",
        help="Run in simulated test mode",
    ),
    peek: bool = typer.Option(
        False,
        "--peek",
        help="Display the raw AI response from the last audit session",
    ),
):
    """
    Autonomously audit a macOS application to verify zero-telemetry / offline claims.
    Uses Accessibility/CDP exploration, speculative batch actions, and network correlation.
    """
    from monitor.privacy_auditor import (
        MacOSAccessibilityScraper,
        ElectronCDPClient,
        NetworkCorrelator,
        BatchPlanner,
        SpeculativeExecutor,
        ReceiptBuilder,
        LiveSocketAuditor,
        UIElement,
    )
    import json as json_lib

    if peek:
        last_log = BatchPlanner.get_last_debug_response()
        if last_log:
            console.print(Panel(
                last_log,
                title="[bold cyan]🔍 TraceTree Last AI Interaction Log[/]",
                border_style="cyan",
                expand=False,
            ))
        else:
            console.print("[yellow]No AI interaction logs found at .tracetree/last_llm_response.txt yet.[/]")
        return

    correlator = NetworkCorrelator()
    resolved_bundle = None
    target_pid = None

    if cdp_port:
        cdp_client = ElectronCDPClient(port=cdp_port)
        if mock:
            cdp_client.set_mock_elements([
                UIElement("btn_settings", "button", "Settings"),
                UIElement("btn_privacy", "button", "Privacy & Security"),
            ])
        ui_provider = cdp_client.get_ui_inventory
        action_dispatcher = lambda elem_id, action, text: cdp_client.click_element_by_id(elem_id)
        resolved_bundle = app_target
    else:
        ax_scraper = MacOSAccessibilityScraper(target_bundle_id=app_target)
        if mock:
            ax_scraper.set_mock_elements([
                UIElement("ax_1", "AXButton", "Preferences"),
                UIElement("ax_2", "AXButton", "Offline Mode"),
            ])
        else:
            # Resolve app name, PID, or bundle ID
            ax_scraper.find_target_pid()
            resolved_bundle = ax_scraper.target_bundle_id
            target_pid = ax_scraper.target_pid

        ui_provider = ax_scraper.get_ui_inventory
        action_dispatcher = lambda elem_id, action, text: ax_scraper.click_element(elem_id)

    target_display = f"{app_target} ({resolved_bundle})" if resolved_bundle and resolved_bundle != app_target else app_target

    console.print(Panel(
        f"[bold cyan]🔍 TraceTree Autonomous Privacy & Offline Verifier[/]\n"
        f"Target: [bold]{target_display}[/]\n"
        f"Mission: [dim]{goal}[/]",
        border_style="cyan",
        expand=False,
    ))

    # Guard against inaccessible or unmounted applications
    if not mock and not cdp_port and not target_pid:
        error_msg = (
            ax_scraper.last_error
            or f"Target application '{app_target}' was not found running and could not be launched."
        )
        console.print(Panel(
            f"[bold red]✖ Target Application Not Accessible[/]\n\n"
            f"{error_msg}\n\n"
            f"[dim]If this application is stored on an external SSD or flash drive, ensure the drive is plugged in and mounted.[/dim]",
            title="[bold red]Inaccessible Target[/]",
            border_style="red",
            expand=False,
        ))

        from monitor.privacy_auditor.speculative_executor import ExecutionSummary
        summary = ExecutionSummary(
            total_steps_executed=0,
            stopped_reason="target_process_inaccessible",
        )
        receipt = ReceiptBuilder.build_receipt(
            target_app=app_target,
            bundle_id=resolved_bundle or (app_target if "." in app_target and not app_target.endswith(".app") else None),
            summary=summary,
            correlator=correlator,
            inconclusive_reason=error_msg,
        )
        if output.lower() == "json":
            console.print(json_lib.dumps(receipt.to_dict(), indent=2))
        else:
            ReceiptBuilder.render_console_report(receipt, console)
        return

    socket_auditor = LiveSocketAuditor(correlator=correlator, target_pid=target_pid) if not mock else None
    planner = BatchPlanner()
    executor = SpeculativeExecutor(
        ui_provider=ui_provider,
        action_dispatcher=action_dispatcher,
        planner=planner,
        network_correlator=correlator,
        debounce_seconds=0.01 if mock else 0.3,
        socket_auditor=socket_auditor,
    )

    from monitor.privacy_auditor.entitlements import EntitlementsAuditor
    ent_violations = EntitlementsAuditor.audit_app_entitlements(app_target)
    if not ent_violations and resolved_bundle:
        ent_violations = EntitlementsAuditor.audit_app_entitlements(resolved_bundle)

    summary = executor.run_exploration(goal=goal, max_total_steps=max_steps)
    receipt = ReceiptBuilder.build_receipt(
        target_app=app_target,
        bundle_id=resolved_bundle or (app_target if "." in app_target and not app_target.endswith(".app") else None),
        summary=summary,
        correlator=correlator,
        entitlement_violations=ent_violations,
    )

    if output.lower() == "json":
        console.print(json_lib.dumps(receipt.to_dict(), indent=2))
    else:
        ReceiptBuilder.render_console_report(receipt, console)


def audit_cli():
    """Standalone CLI entrypoint for twig audit."""
    typer.run(privacy_audit)


@app.command(name="train")
def train_cmd():
    """Run the TraceTree ML training pipeline."""
    train_cli()


@app.command(name="cve-sync")
def cve_sync_subcmd(
    nvd_key: str = typer.Option(
        None,
        "--nvd-key",
        envvar="NVD_API_KEY",
        help="NVD API key (optional). Get one at nvd.nist.gov/developers/request-an-api-key",
    ),
    no_ai: bool = typer.Option(False, "--no-ai", help="Skip AI parsing — store raw CVEs only."),
    force: bool = typer.Option(False, "--force", "-f", help="Force sync even if <24h since last sync."),
):
    """Sync CVE threat intelligence (NVD, CISA KEV, OSV) and parse with AI."""
    _cve_sync_cmd(nvd_key=nvd_key, no_ai=no_ai, force=force)


@app.command(
    name="adaptive-npm",
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def adaptive_npm_cmd(ctx: typer.Context):
    """Run adaptive npm package analysis."""
    from npm_adaptive.cli import main as adaptive_main
    raise typer.Exit(adaptive_main(list(ctx.args)))


_LEGACY_COMMAND_MAP = {
    "cascade-analyze": "twig analyze",
    "cascade-train": "twig train",
    "cascade-watch": "twig watch",
    "cascade-check": "twig check",
    "cascade-scan": "twig scan",
    "cascade-install-hook": "twig install-hook",
    "cascade-uninstall-hook": "twig uninstall-hook",
    "cascade-dashboard": "twig dashboard",
    "cascade-cve-sync": "twig cve-sync",
    "cascade-adaptive-npm": "twig adaptive-npm",
    "cascade-audit": "twig audit",
}


def deprecated_cascade_cli():
    """Fail with a clear migration error when any legacy cascade-* command is invoked."""
    invoked = Path(sys.argv[0]).name if sys.argv else "cascade-analyze"
    replacement = _LEGACY_COMMAND_MAP.get(invoked, "twig")
    sys.stderr.write(
        f"Error: '{invoked}' has been replaced by 'twig'.\n"
        f"Run `{replacement} [options]` instead (see `twig --help`).\n"
    )
    raise SystemExit(1)


if __name__ == "__main__":
    app()
