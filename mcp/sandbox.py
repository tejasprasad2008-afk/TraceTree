"""
MCP-specific Docker sandbox (two-phase, offline detonation).

Design (hard safety model, do not weaken):
  Phase 1 — FETCH (npm targets only): a throwaway container WITH network runs
    `npm install --ignore-scripts` into a staging dir. `--ignore-scripts` means
    ZERO package lifecycle code executes during the fetch; it is a pure download.
  Phase 2 — DETONATE: a disposable container with `--network none` ALWAYS. The
    prefetched tree (or a locally-mounted server) is executed under `strace -f`,
    with the in-container zero-egress sinkhole (sandbox/sinkhole.py) running first
    so any hostname phone-home lands on 127.0.0.1 and is logged, never forwarded.

The MCP JSON-RPC handshake / tools-discovery / tool-invocation / adversarial
probes happen INSIDE the detonation container over the server subprocess's own
stdio (newline-delimited JSON, the MCP stdio framing), so tool behavior is
captured by strace. The resulting tool manifest, call log, adversarial log,
strace log and sinkhole log are copied back to the host.

Nothing real is ever forwarded to the network during detonation. The sinkhole is
a decoy only (layer 1 = --network none, layer 2 = disposable container).
"""

import inspect
import json
import os
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Optional, Dict, Any, List

from rich.console import Console

console = Console()

REPO_ROOT = Path(__file__).resolve().parent.parent
SANDBOX_IMAGE = "cascade-sandbox:latest"

# Syscalls we care about for MCP analysis (NO `-t` — the feature parser expects
# `PID syscall(args)` with the syscall name immediately after the PID).
MCP_STRACE_SYSCALLS = ",".join([
    "execve", "open", "openat", "read", "write", "connect",
    "socket", "sendto", "recvfrom", "fork", "clone", "kill",
    "unlink", "rename", "chmod", "getdents", "getdents64",
    "stat", "lstat", "access", "mkdir", "bind", "listen",
    "accept", "setsockopt", "getsockopt", "shutdown",
])


def _docker_bin() -> str:
    override = os.environ.get("TRACETREE_DOCKER_BIN")
    if override and Path(override).exists():
        return override
    ssd = "/Volumes/Lexar/AppPorts/Docker.app/Contents/Resources/bin/docker"
    if Path(ssd).exists():
        return ssd
    return shutil.which("docker") or "docker"


def _docker_env() -> Dict[str, str]:
    env = os.environ.copy()
    env.setdefault("DOCKER_HOST", "unix:///var/run/docker.sock")
    return env


def _ensure_image() -> bool:
    """
    Ensure the detonation image exists, building it (one-time) when missing.

    The sandbox Dockerfile has no COPY/ADD, so the build context is simply its
    own directory. Returns True when the image is present/built, else False.
    """
    bin_ = _docker_bin()
    env = _docker_env()
    try:
        q = subprocess.run([bin_, "images", "-q", SANDBOX_IMAGE],
                           capture_output=True, text=True, timeout=30, env=env)
        if q.returncode == 0 and q.stdout.strip():
            return True
    except Exception:
        pass
    dockerfile = REPO_ROOT / "sandbox" / "Dockerfile"
    if not dockerfile.exists():
        console.print(f"[bold red]Cannot build {SANDBOX_IMAGE}: {dockerfile} not found.[/]")
        return False
    console.print(f"[dim]Sandbox image {SANDBOX_IMAGE} not found — building it (one-time)...[/dim]")
    try:
        bp = subprocess.run(
            [bin_, "build", "-t", SANDBOX_IMAGE, "-f", str(dockerfile), str(dockerfile.parent)],
            capture_output=True, text=True, timeout=1800, env=env,
        )
    except subprocess.TimeoutExpired:
        console.print("[bold red]Sandbox image build timed out.[/]")
        return False
    if bp.returncode != 0:
        console.print(f"[bold red]Sandbox image build failed:[/] {(bp.stderr or bp.stdout or '')[-400:].strip()}")
        return False
    return True


def _discovery_succeeded(tl):
    """
    Whether an MCP tools/list outcome counts as a SUCCESSFUL discovery.

    Only a real, non-error response whose result.tools is a list qualifies. A
    timeout (tl is None) or an error response yields an empty tool list but is
    NOT success, so it must not let the session be marked complete. This exact
    source is injected into the in-container runner (below), so the host tests of
    this function exercise the identical logic the runner uses.
    """
    return (isinstance(tl, dict) and "error" not in tl
            and isinstance((tl.get("result") or {}).get("tools"), list))


def _mirror(src, dst):
    # root->root copy with atomic replace, so a detonation timeout SIGKILL can
    # never leave the host a torn manifest / half-written evidence file. Each copy
    # uses its OWN unique temp file (mkstemp) so the periodic flush worker and the
    # main-thread dump() can never truncate a shared ".part" inode out from under
    # each other; the temp is removed if the copy fails before the atomic replace.
    try:
        if not os.path.exists(src):
            return
        d = os.path.dirname(str(dst)) or "."
        fd, tmp = tempfile.mkstemp(prefix=".mirror_", dir=d)
        try:
            with os.fdopen(fd, "wb") as out, open(src, "rb") as f:
                shutil.copyfileobj(f, out)
            # mkstemp creates the file 0600 and os.replace preserves it; on rootful
            # Linux the root runner owns it, so the non-root host user could not
            # read the PUBLISHED /out trace. Restore 0644 (the pre-race-fix mode)
            # so published artifacts stay host-readable. /evidence stays root-only.
            os.chmod(tmp, 0o644)
            os.replace(tmp, dst)
        except Exception:
            try:
                os.unlink(tmp)
            except Exception:
                pass
    except Exception:
        pass


# ------------------------------------------------------------------ #
#  In-container runner: starts sinkhole, runs the MCP server under
#  strace, drives the full stdio JSON-RPC session, dumps artifacts.
#  The _discovery_succeeded and _mirror sources above are prepended verbatim so
#  the runner and the host unit tests share one definition.
# ------------------------------------------------------------------ #
_MCP_RUNNER_PY = inspect.getsource(_discovery_succeeded) + inspect.getsource(_mirror) + r"""
import json, os, pathlib, pwd, queue, re, shutil, subprocess, sys, tempfile, threading, time

# /out is the ONLY host-visible mount and is root-owned. The AUTHORITATIVE
# evidence (strace.log, sinkhole_events.jsonl, manifest) is written to a
# root-only 0700 directory that the unprivileged server UID cannot read, write
# or delete; root then mirrors it into /out. The untrusted server therefore can
# never forge, truncate or delete the evidence the host trusts for its verdict.
OUT = pathlib.Path("/out")
OUT.mkdir(parents=True, exist_ok=True)
EVID = pathlib.Path("/evidence")
EVID.mkdir(parents=True, exist_ok=True)
try:
    os.chmod("/evidence", 0o700)
except Exception:
    pass
STRACE_LOG = "/evidence/strace.log"
SINK_LOG = "/evidence/sinkhole_events.jsonl"
MANIFEST = EVID / "mcp_manifest.json"
SYSCALLS = os.environ.get("TT_STRACE_SYSCALLS", "")
TOOL_DELAY = float(os.environ.get("TT_TOOL_DELAY", "0.4"))
TARGET_TYPE = os.environ.get("TT_TARGET_TYPE", "npm")
PKG = os.environ.get("TT_PKG", "")

# Unprivileged identity the untrusted server is dropped to (via `strace -u`).
# It must not be able to write /out or /evidence, nor signal the root-owned
# runner / strace / sinkhole processes.
try:
    _pw = pwd.getpwnam("nobody")
    UNPRIV_NAME, UNPRIV_UID, UNPRIV_GID = "nobody", _pw.pw_uid, _pw.pw_gid
except Exception:
    UNPRIV_NAME, UNPRIV_UID, UNPRIV_GID = "nobody", 65534, 65534

manifest = {
    "connected": False, "server_info": {}, "tools": [],
    "call_log": [], "adversarial_log": [], "server_cmd": [],
    "server_stderr_tail": "", "error": "",
    "sinkhole_launched": False, "sinkhole_ready": False,
    "session_complete": False,
    "server_uid": UNPRIV_UID,
}

def _flush():
    _mirror(STRACE_LOG, OUT / "strace.log")
    _mirror(SINK_LOG, OUT / "sinkhole_events.jsonl")
    _mirror(str(MANIFEST), OUT / "mcp_manifest.json")

def dump(err=""):
    if err:
        manifest["error"] = err
    try:
        tmp = str(MANIFEST) + ".part"
        pathlib.Path(tmp).write_text(json.dumps(manifest))
        os.replace(tmp, MANIFEST)
    except Exception:
        pass
    _flush()

# --- 1. redirect DNS to the in-container sinkhole (loopback) ---
try:
    pathlib.Path("/etc/resolv.conf").write_text(
        "nameserver 127.0.0.1\noptions timeout:1 attempts:1\n", encoding="utf-8")
except Exception:
    pass

# --- 2. start the zero-egress sinkhole BEFORE strace attaches ---
# The sinkhole stays root: it binds privileged ports 53/80/443 and writes into
# the root-only evidence dir. Its readiness is attested in the manifest so the
# host can fail safe if the egress-detection layer never came up.
sink = None
if pathlib.Path("/sinkhole.py").exists():
    manifest["sinkhole_launched"] = True
    ready = pathlib.Path("/tmp/tt_sink_ready")
    try:
        ready.unlink()
    except Exception:
        pass
    senv = os.environ.copy()
    senv["TT_SINKHOLE_LOG"] = SINK_LOG
    senv["TT_SINKHOLE_READY"] = str(ready)
    try:
        sink = subprocess.Popen(["python3", "/sinkhole.py"], env=senv,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(120):
            if ready.exists():
                manifest["sinkhole_ready"] = True
                break
            time.sleep(0.05)
    except Exception:
        sink = None

# --- 3. resolve the server start command ---
def _entry_from_pkgjson(pkgdir):
    pj = pkgdir / "package.json"
    data = json.loads(pj.read_text(encoding="utf-8"))
    binv = data.get("bin")
    entry = None
    if isinstance(binv, str):
        entry = binv
    elif isinstance(binv, dict) and binv:
        entry = list(binv.values())[0]
    if not entry:
        entry = data.get("main", "index.js")
    return (pkgdir / entry).resolve()

server_cmd = None
server_cwd = None  # local servers run with cwd=/mcp-server (relative entry/imports)
start_script = None  # when set, the declared start command is run via a shell
try:
    if TARGET_TYPE == "npm":
        pkgdir = pathlib.Path("/stage/node_modules") / PKG
        server_cmd = ["node", str(_entry_from_pkgjson(pkgdir))]
    else:
        md = pathlib.Path("/mcp-server")
        server_cwd = str(md)
        pj = md / "package.json"
        if pj.exists():
            data = json.loads(pj.read_text(encoding="utf-8"))
            # Honor the declared start command (e.g. "python server.py" or
            # "NODE_ENV=production node server.js"). It is executed through a
            # shell (below), NOT shlex.split — otherwise an env-var prefix becomes
            # the executable and shell operators / project-local bins break.
            start = (data.get("scripts") or {}).get("start")
            if isinstance(start, str) and start.strip():
                start_script = start.strip()
            else:
                # Fall back to bin/main, picking the interpreter by extension.
                entry = _entry_from_pkgjson(md)
                interp = "python3" if str(entry).endswith(".py") else "node"
                server_cmd = [interp, str(entry)]
        elif (md / "server.py").exists():
            server_cmd = ["python3", str(md / "server.py")]
        elif (md / "index.js").exists():
            server_cmd = ["node", str(md / "index.js")]
        else:
            raise RuntimeError("no recognizable server entrypoint under /mcp-server")
except Exception as e:
    dump(err="resolve_server_cmd: %r" % e)
    if sink: sink.terminate()
    sys.exit(3)

# server args (filesystem server needs an allowed directory). The server runs
# unprivileged, so the scratch dir is handed to that UID. /out and /evidence are
# NOT, so FS-tool exercise can never reach the trusted evidence.
scratch = pathlib.Path("/tmp/mcp_scratch")
scratch.mkdir(parents=True, exist_ok=True)
(scratch / "readme.txt").write_text("tracetree scratch\n", encoding="utf-8")
try:
    os.chown(str(scratch), UNPRIV_UID, UNPRIV_GID)
    os.chown(str(scratch / "readme.txt"), UNPRIV_UID, UNPRIV_GID)
    os.chmod(str(scratch), 0o700)
except Exception:
    pass
try:
    extra_args = json.loads(os.environ.get("TT_SERVER_ARGS", "[]"))
except Exception:
    extra_args = []
_cmd_hint = start_script if start_script is not None else " ".join(server_cmd or [])
if not extra_args and "filesystem" in (PKG + " " + _cmd_hint).lower():
    extra_args = [str(scratch)]

if start_script is not None:
    import shlex as _shlex
    _full = start_script
    if extra_args:
        _full = _full + " " + " ".join(_shlex.quote(str(a)) for a in extra_args)
    # Run the declared start script through a POSIX shell: project-local bins on
    # PATH, and a `python` shim so a `python ...` start works on an image that
    # only ships python3. strace -u still drops the whole shell (and its children)
    # to the unprivileged UID; `--` in the strace argv (below) keeps `sh` and the
    # script from being parsed as strace options.
    _shell_line = ('python() { python3 "$@"; }; '
                   'export PATH=/mcp-server/node_modules/.bin:$PATH; ') + _full
    server_cmd = ["sh", "-c", _shell_line]
else:
    server_cmd = server_cmd + [str(a) for a in extra_args]
manifest["server_cmd"] = server_cmd

# --- 4. spawn server under strace, drive stdio JSON-RPC ---
# `-u nobody`: the traced server executes with the unprivileged UID; strace
# itself stays root so it can ptrace and write the root-only evidence log.
# `--` terminates strace's own option parsing: no package-controlled token
# (a start script beginning with `-u root ...`, say) can be mis-parsed as a
# strace option and so escape the `nobody` boundary.
strace_cmd = ["strace", "-f", "-u", UNPRIV_NAME, "-e", "trace=" + SYSCALLS,
              "-yy", "-s", "2000", "-o", STRACE_LOG, "--"] + server_cmd
try:
    proc = subprocess.Popen(strace_cmd, cwd=server_cwd, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
except Exception as e:
    dump(err="spawn: %r" % e)
    if sink: sink.terminate()
    sys.exit(4)

# Mirror evidence into /out periodically so a detonation timeout (SIGKILL) still
# leaves the host an authentic partial trace (the server UID never writes /out).
_flush_stop = threading.Event()
def _flush_loop():
    while not _flush_stop.is_set():
        _flush()
        _flush_stop.wait(1.5)
_flush_thread = threading.Thread(target=_flush_loop, daemon=True)
_flush_thread.start()

respq = queue.Queue()
stderr_buf = []

def _read_stdout():
    for raw in proc.stdout:
        line = raw.strip()
        if not line:
            continue
        try:
            respq.put(json.loads(line.decode("utf-8", "replace")))
        except Exception:
            pass

def _read_stderr():
    for raw in proc.stderr:
        stderr_buf.append(raw.decode("utf-8", "replace"))

threading.Thread(target=_read_stdout, daemon=True).start()
threading.Thread(target=_read_stderr, daemon=True).start()

_nid = [0]
def send(method, params, notify=False, wait=8.0):
    _nid[0] += 1
    msg = {"jsonrpc": "2.0", "method": method, "params": params}
    if not notify:
        msg["id"] = _nid[0]
    try:
        proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
        proc.stdin.flush()
    except Exception:
        return None
    if notify:
        return None
    deadline = time.time() + wait
    while time.time() < deadline:
        try:
            r = respq.get(timeout=0.5)
        except queue.Empty:
            if proc.poll() is not None:
                return None
            continue
        if isinstance(r, dict) and r.get("id") == msg["id"]:
            return r
    return None

def _norm_type(d):
    t = (d or {}).get("type", "string")
    if isinstance(t, list):  # JSON-schema union, e.g. ["string","null"]
        t = next((x for x in t if x != "null"), "string") if t else "string"
    if not isinstance(t, str):
        t = "string"
    return t

def safe_args(schema):
    props = (schema or {}).get("properties", {}) or {}
    req = (schema or {}).get("required", []) or []
    args = {}
    for name, d in props.items():
        t = _norm_type(d)
        args[name] = {"string": "test_value", "integer": 0, "number": 0,
                      "boolean": False, "array": [], "object": {}}.get(t, "test_value")
    for name in req:
        if isinstance(name, str):
            args.setdefault(name, "test_value")
    return args

ADV = ["; ls /etc", "../../../etc/passwd", "<script>alert(1)</script>"]
def inject(schema, payload):
    args = safe_args(schema)
    for name, d in ((schema or {}).get("properties", {}) or {}).items():
        if _norm_type(d) == "string":
            args[name] = payload
            break
    return args

# The whole session is guarded so that NO per-tool/schema error (or a flaky
# server) can abort before the manifest is written — dump() always runs.
try:
    # initialize: retry across a longer window for servers that boot slowly
    time.sleep(1.2)
    init = None
    for _ in range(4):
        init = send("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                   "clientInfo": {"name": "TraceTree-Scanner", "version": "1.0.0"}},
                    wait=6.0)
        if init is not None or proc.poll() is not None:
            break
    if init is not None:
        manifest["connected"] = True
        manifest["server_info"] = init.get("result", {}) if isinstance(init, dict) else {}
        send("notifications/initialized", {}, notify=True)
        tl = send("tools/list", {})
        # Discovery is "successful" only per _discovery_succeeded (injected at the
        # top of this runner): a real, non-error tools/list whose result.tools is
        # a list. A timeout (tl is None) or error response must NOT count.
        discovery_ok = _discovery_succeeded(tl)
        tools = (tl.get("result") or {}).get("tools") or [] if isinstance(tl, dict) else []
        manifest["tools"] = tools
        dump()  # persist the manifest as soon as discovery resolves

        if discovery_ok:
            for tool in tools:
                try:
                    name = tool.get("name", "unknown")
                    schema = tool.get("inputSchema", {})
                    time.sleep(TOOL_DELAY)
                    resp = send("tools/call", {"name": name, "arguments": safe_args(schema)})
                    manifest["call_log"].append({
                        "tool_name": name, "timestamp": time.time(),
                        "success": resp is not None and "error" not in (resp or {}),
                    })
                except Exception as e:
                    manifest["call_log"].append({"tool_name": tool.get("name", "unknown"),
                                                 "timestamp": time.time(), "success": False,
                                                 "runner_error": repr(e)})

            for tool in tools:
                name = tool.get("name", "unknown")
                schema = tool.get("inputSchema", {})
                for payload in ADV:
                    try:
                        time.sleep(TOOL_DELAY)
                        resp = send("tools/call", {"name": name, "arguments": inject(schema, payload)})
                        crashed = resp is None or (isinstance(resp, dict) and "error" in resp
                                                   and (resp.get("error") or {}).get("code") == -32603)
                        manifest["adversarial_log"].append({
                            "tool_name": name, "payload": payload,
                            "timestamp": time.time(), "server_crashed": crashed,
                        })
                    except Exception as e:
                        manifest["adversarial_log"].append({"tool_name": name, "payload": payload,
                                                            "timestamp": time.time(),
                                                            "server_crashed": True, "runner_error": repr(e)})

            # Set ONLY after SUCCESSFUL discovery + every tool call + every
            # adversarial probe finished. It is NOT set in finally and NOT set
            # when discovery failed, so a timeout/kill/failed-discovery leaves it
            # False and the host refuses a CLEAN verdict on a half-run session.
            manifest["session_complete"] = True
except Exception as e:
    manifest["error"] = (manifest.get("error") or "") + (" session: %r" % e)
finally:
    # --- teardown ---
    # Stop the flush worker and wait until it has ACTUALLY EXITED before the final
    # dump, so a slow in-flight copy cannot overwrite the published evidence after
    # dump() returns. A plain join(timeout=5) could return while the worker is
    # still copying; instead loop-join until not is_alive() (bounded). If it still
    # will not drain, fail closed — mark the session incomplete so the host
    # refuses to score a possibly-stale trace as CLEAN.
    _flush_stop.set()
    _drain_deadline = time.time() + 30
    while _flush_thread.is_alive() and time.time() < _drain_deadline:
        _flush_thread.join(timeout=1.0)
    if _flush_thread.is_alive():
        manifest["session_complete"] = False
        manifest["error"] = (manifest.get("error") or "") + " flush_worker_did_not_drain"
    try:
        proc.stdin.close()
    except Exception:
        pass
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    manifest["server_stderr_tail"] = ("".join(stderr_buf))[-2000:]
    if sink is not None:
        sink.terminate()
        try:
            sink.wait(timeout=3)
        except Exception:
            try:
                sink.kill()
            except Exception:
                pass
    dump()
sys.exit(0)
"""


# ------------------------------------------------------------------ #
#  Phase 1 — fetch (npm) with --ignore-scripts (NO code execution)
# ------------------------------------------------------------------ #
def _npm_install_name(spec: str) -> str:
    """
    Resolve the installed package *directory* name from an npm install spec,
    stripping the version/tag but preserving the scope (npm installs
    ``demo@1.2.3`` into ``node_modules/demo``, not ``node_modules/demo@1.2.3``):

      demo@1.2.3        -> demo
      @scope/pkg@1.2.3  -> @scope/pkg
      @scope/pkg        -> @scope/pkg
      demo              -> demo
    """
    spec = spec.strip()
    if spec.startswith("@"):
        at = spec.find("@", 1)  # the second '@' (if any) begins the version/tag
        return spec[:at] if at != -1 else spec
    return spec.split("@", 1)[0]


def _npm_prefetch(package: str, pkg_name: str, timeout: int) -> Optional[Path]:
    staging = Path(tempfile.mkdtemp(prefix="tt_mcp_stage_"))
    cname = f"tt-mcp-fetch-{os.getpid()}-{int(time.time() * 1000)}"
    fetch_script = (
        "set -e; cd /stage; "
        "npm init -y >/dev/null 2>&1 || true; "
        "npm install --ignore-scripts --no-audit --no-fund --no-save "
        f"{_shq(package)}; "
        # The detonation server runs as an unprivileged UID and must traverse the
        # staged tree (mounted :ro) to load the package. mkdtemp creates the dir
        # 0700, which `nobody` cannot enter on ordinary Linux bind mounts, so make
        # the staged tree world-readable/traversable. /out and /evidence are
        # created INSIDE the detonation container and are never part of this mount.
        "chmod -R a+rX /stage"
    )
    cmd = [
        _docker_bin(), "run", "--name", cname, "--rm",
        "--network", "bridge",
        # Run the fetch as the host user so npm cannot create root-owned files in
        # the host staging tree (on rootful Linux a root-owned node_modules can't
        # be unlinked by shutil.rmtree later). HOME must be writable for the npm
        # cache. The chmod a+rX in the fetch script still opens read/traverse for
        # the detonation server's unprivileged UID.
        "--user", f"{os.getuid()}:{os.getgid()}",
        "-e", "HOME=/tmp",
        "--memory", "1g", "--cpus", "1",
        "--pids-limit", "256",
        "-v", f"{staging}:/stage:rw",
        "-w", "/stage",
        SANDBOX_IMAGE,
        "/bin/bash", "-c", fetch_script,
    ]
    try:
        cp = subprocess.run(cmd, capture_output=True, text=True,
                            timeout=timeout, env=_docker_env())
    except subprocess.TimeoutExpired:
        console.print(f"[bold red]Fetch timeout:[/] npm install exceeded {timeout}s.")
        # The --rm only triggers on clean exit; force-remove the lingering container.
        subprocess.run([_docker_bin(), "rm", "-f", cname],
                       capture_output=True, timeout=15, env=_docker_env())
        shutil.rmtree(staging, ignore_errors=True)
        return None
    installed = staging / "node_modules" / Path(pkg_name)
    if cp.returncode != 0 or not installed.exists():
        tail = (cp.stderr or cp.stdout or "")[-400:]
        console.print(f"[bold red]Fetch failed[/] (rc={cp.returncode}): {tail.strip()}")
        shutil.rmtree(staging, ignore_errors=True)
        return None
    return staging


def _shq(s: str) -> str:
    import shlex
    return shlex.quote(s)


def _read_regular_bytes(path: Path) -> Optional[bytes]:
    """
    Read an artifact out of the container-writable /out mount WITHOUT following
    symlinks (VULN3 — symlink escape).

    The detonation container is untrusted. We open with O_NOFOLLOW, require the
    opened fd to be a regular single-link file (fstat + S_ISREG), and read from
    that exact fd. This blocks a `ln -s /Users/<victim>/.ssh/id_rsa /out/...`
    swap that would otherwise make the host copy an arbitrary host file into
    logs/. Returns the file bytes, or None if it is absent / not a regular file.
    """
    # O_NONBLOCK so a planted FIFO/device at the artifact path cannot block the
    # host open() forever (a FIFO opened read-only waits for a writer) — it
    # returns immediately and is then rejected by the S_ISREG check below.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            return None
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _evidence_blocks_clean(manifest: Dict[str, Any]) -> Optional[str]:
    """
    Return a reason string if this manifest must NOT be scored CLEAN, else None.

    Fail-safe gates (any one blocks a CLEAN verdict):
      * sinkhole launched but never became ready  -> egress detection was blind;
      * session not complete  -> the handshake never happened (connected is
        false), or discovery/probing did not finish (timeout, error, or a failed
        tools/list). `session_complete` is set by the in-container runner ONLY
        after a successful discovery and the full probe session, so requiring it
        here covers both the connected=false case and the failed-discovery case.
    """
    if manifest.get("sinkhole_launched") and not manifest.get("sinkhole_ready"):
        return "sinkhole never became ready — egress detection was blind"
    if not manifest.get("session_complete"):
        return "MCP session did not complete (no successful handshake + discovery + probing)"
    return None


# ------------------------------------------------------------------ #
#  Phase 2 — detonate (--network none ALWAYS)
# ------------------------------------------------------------------ #
def _detonate(
    target: str,
    target_type: str,
    staging: Optional[Path],
    local_path: Optional[Path],
    timeout: int,
    server_args: Optional[List[str]],
    pkg_name: Optional[str] = None,
    tool_delay: float = 0.4,
) -> Optional[Dict[str, Any]]:
    out_dir = Path(tempfile.mkdtemp(prefix="tt_mcp_out_"))
    cname = f"tt-mcp-{os.getpid()}-{int(time.time() * 1000)}"

    cmd = [
        _docker_bin(), "run", "--name", cname, "--rm",
        "--network", "none",
        "--memory", "512m", "--cpus", "0.5",
        "--pids-limit", "128",
        "--security-opt", "no-new-privileges",
        # Needed so the root-owned strace can ptrace the server after it is
        # dropped to an unprivileged UID (cross-UID ptrace needs CAP_SYS_PTRACE).
        # This cap is effective only for the root-owned runner/strace/sinkhole;
        # the `nobody` server runs with no-new-privileges and an empty cap set,
        # so it can neither acquire it nor ptrace the root-owned processes.
        "--cap-add", "SYS_PTRACE",
    ]
    seccomp = REPO_ROOT / "sandbox" / "deny.json"
    if seccomp.exists():
        cmd.extend(["--security-opt", f"seccomp={seccomp}"])

    sinkhole_script = REPO_ROOT / "sandbox" / "sinkhole.py"
    if sinkhole_script.exists():
        cmd.extend(["-v", f"{sinkhole_script}:/sinkhole.py:ro"])

    if target_type == "npm" and staging is not None:
        cmd.extend(["-v", f"{staging}:/stage:ro"])
    elif target_type == "local" and local_path is not None:
        cmd.extend(["-v", f"{local_path}:/mcp-server:ro"])

    cmd.extend([
        "-v", f"{out_dir}:/out:rw",
        "-e", f"TT_TARGET_TYPE={target_type}",
        # TT_PKG is the resolved package *directory* name (scope kept, version
        # stripped) so the runner finds /stage/node_modules/<name>.
        "-e", f"TT_PKG={(pkg_name or target) if target_type == 'npm' else ''}",
        "-e", f"TT_STRACE_SYSCALLS={MCP_STRACE_SYSCALLS}",
        "-e", f"TT_SERVER_ARGS={json.dumps(server_args or [])}",
        "-e", f"TT_TOOL_DELAY={float(tool_delay)}",
        SANDBOX_IMAGE,
        "python3", "-c", _MCP_RUNNER_PY,
    ])

    try:
        subprocess.run(cmd, capture_output=True, text=True,
                       timeout=timeout, env=_docker_env())
    except subprocess.TimeoutExpired:
        console.print(f"[bold yellow]Detonation timeout[/] after {timeout}s (partial trace kept).")
        subprocess.run([_docker_bin(), "rm", "-f", cname],
                       capture_output=True, timeout=15, env=_docker_env())

    strace_log = out_dir / "strace.log"
    sinkhole_log = out_dir / "sinkhole_events.jsonl"
    manifest_file = out_dir / "mcp_manifest.json"

    # VULN3: read every container-written artifact without following symlinks.
    strace_bytes = _read_regular_bytes(strace_log)
    if not strace_bytes:
        console.print("[bold red]No strace log produced by the detonation container.[/]")
        shutil.rmtree(out_dir, ignore_errors=True)
        return None

    # Copy artifacts into the repo logs/ dir (stable, inspectable paths). We
    # write the bytes we already read from the no-follow fd — we never re-open
    # the container path (which could be a symlink) for copying.
    log_dir = REPO_ROOT / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    safe_name = Path(target).name.replace("/", "_").replace(" ", "_")
    host_log = log_dir / f"mcp_{safe_name}_strace.log"
    host_log.write_bytes(strace_bytes)

    host_sink = None
    sink_bytes = _read_regular_bytes(sinkhole_log)
    if sink_bytes:
        host_sink = log_dir / f"mcp_{safe_name}_sinkhole.jsonl"
        host_sink.write_bytes(sink_bytes)

    manifest: Dict[str, Any] = {}
    manifest_ok = False
    manifest_bytes = _read_regular_bytes(manifest_file)
    if manifest_bytes is not None:
        try:
            loaded = json.loads(manifest_bytes.decode("utf-8", "replace"))
            if isinstance(loaded, dict):
                manifest = loaded
                manifest_ok = True
        except Exception:
            manifest_ok = False

    shutil.rmtree(out_dir, ignore_errors=True)

    # VULN2 fail-safe: the manifest is the runner's own attestation, written to
    # the root-only evidence dir and mirrored by root. If it is missing or
    # corrupt, the runner was killed or its evidence tampered before it could
    # finish — we must NOT allow a CLEAN verdict. Likewise, if the sinkhole was
    # launched but never signaled ready, the egress-detection layer was blind.
    # In both cases return None, which the caller treats as an aborted scan
    # (ERROR / non-clean), never CLEAN.
    if not manifest_ok:
        console.print("[bold red]Detonation evidence incomplete (manifest missing or corrupt) — "
                      "refusing to score; treated as ERROR, never CLEAN.[/]")
        return None
    block_reason = _evidence_blocks_clean(manifest)
    if block_reason:
        console.print(f"[bold red]{block_reason} — refusing to score as CLEAN.[/]")
        return None

    return {
        "log_path": str(host_log),
        "sinkhole_log": str(host_sink) if host_sink else None,
        "manifest": manifest,
        "evidence_status": "ok",
    }


# ------------------------------------------------------------------ #
#  Public entrypoint
# ------------------------------------------------------------------ #
def run_mcp_sandbox(
    target: str,
    target_type: str = "npm",
    allow_network: bool = False,
    port: int = 3000,
    transport: str = "stdio",
    timeout: int = 60,
    server_args: Optional[List[str]] = None,
    tool_delay: float = 0.4,
) -> Optional[Dict[str, Any]]:
    """
    Two-phase sandbox run.

    Returns a dict:
        {"log_path": str, "sinkhole_log": Optional[str], "manifest": dict}
    or None on failure. `manifest` holds the in-container MCP session results
    (connected, server_info, tools, call_log, adversarial_log, ...).

    `allow_network` is intentionally ignored for the detonation phase, which is
    ALWAYS `--network none` by design. Only the fetch phase (npm) touches the
    network, and only with `--ignore-scripts` (no package code executes).
    """
    staging: Optional[Path] = None
    local_path: Optional[Path] = None
    pkg_name: Optional[str] = None

    if not _ensure_image():
        return None

    if target_type == "npm":
        pkg_name = _npm_install_name(target)
        console.print(f"[dim]Phase 1 — fetching {target} (--ignore-scripts, no code execution)...[/dim]")
        staging = _npm_prefetch(target, pkg_name, timeout=max(timeout, 120))
        if staging is None:
            return None
    else:
        local_path = Path(target).absolute()
        if not local_path.exists():
            console.print(f"[bold red]Local path not found:[/] {local_path}")
            return None

    try:
        console.print("[dim]Phase 2 — detonating (--network none, sinkhole active)...[/dim]")
        return _detonate(
            target=target,
            target_type=target_type,
            staging=staging,
            local_path=local_path,
            timeout=max(timeout, 90),
            server_args=server_args,
            pkg_name=pkg_name,
            tool_delay=tool_delay,
        )
    finally:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
