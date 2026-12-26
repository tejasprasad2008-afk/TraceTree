#!/usr/bin/env python3
"""
Download raw clean PyPI archives and encrypted real malicious PyPI sample ZIPs
directly onto /Volumes/Lexar for later isolated Docker detonation.

Safety guarantees:
  - Refuses to write under internal storage if path is not on /Volumes/Lexar (unless overridden explicitly).
  - NEVER unzips, extracts, imports, or executes any downloaded archive on the host.
  - Saves malicious archives as `.zip.encrypted` with mode 0600 so double-clicking cannot auto-extract them.
  - Deduplicates clean packages against the malicious package list.
  - Limits each malicious package family to 1 sample by default for diverse GroupKFold evaluation.
  - Uses bounded batch sizes and request delays to keep RAM, CPU, and network usage low.
"""

import argparse
import hashlib
import json
import os
import random
import re
import shutil
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

DEFAULT_OUT_DIR = Path("/Volumes/Lexar/tracetree_training")
DATADOG_REPO = "DataDog/malicious-software-packages-dataset"
DATADOG_PYPI_CONTENTS_URL = f"https://api.github.com/repos/{DATADOG_REPO}/contents/samples/pypi"
DATADOG_PYPI_MANIFEST_URL = f"https://raw.githubusercontent.com/{DATADOG_REPO}/main/samples/pypi/manifest.json"
DATADOG_RAW_BASE = f"https://raw.githubusercontent.com/{DATADOG_REPO}/main/"

# Small/medium widely used PyPI packages — excludes giant ML/binary wheels
# (torch, tensorflow, scipy, transformers, opencv, playwright, botocore, etc.)
CURATED_CLEAN_PYPI: List[str] = [
    "six", "idna", "certifi", "charset-normalizer", "urllib3", "requests",
    "click", "colorama", "pyyaml", "toml", "tomli", "packaging", "attrs",
    "cattrs", "pluggy", "iniconfig", "itsdangerous", "markupsafe", "jinja2",
    "werkzeug", "flask", "blinker", "typer", "rich", "markdown-it-py", "mdurl",
    "pygments", "tabulate", "tqdm", "python-dotenv", "environs", "marshmallow",
    "jsonschema", "fastjsonschema", "pyparsing", "python-dateutil", "pytz",
    "tzdata", "arrow", "pendulum", "croniter", "httpx", "httpcore", "h11",
    "anyio", "sniffio", "starlette", "fastapi", "uvicorn", "aiofiles",
    "aiohttp", "multidict", "yarl", "frozenlist", "aiosignal", "propcache",
    "soupsieve", "beautifulsoup4", "html5lib", "webencodings", "lxml",
    "cssselect", "chardet", "tablib", "xlrd", "xlsxwriter", "python-slugify",
    "text-unidecode", "unidecode", "inflect", "more-itertools", "toolz",
    "boltons", "decorator", "wrapt", "cachetools", "diskcache", "tenacity",
    "backoff", "retrying", "structlog", "loguru", "psutil", "watchdog",
    "filelock", "portalocker", "platformdirs", "appdirs", "pyjwt", "jwcrypto",
    "ecdsa", "pyasn1", "pyasn1-modules", "rsa", "qrcode", "feedparser",
    "markdown", "mistune", "bleach", "nh3", "defusedxml", "xmltodict",
    "jmespath", "jsonpath-ng", "dicttoxml", "networkx", "sympy", "semver",
    "validators", "email-validator", "dnspython", "phonenumbers", "faker",
    "freezegun", "responses", "pytest", "coverage", "flake8", "isort",
    "pycodestyle", "pyflakes", "mccabe", "mypy-extensions", "typing-extensions",
    "annotated-types", "pydantic-core", "pydantic", "sqlparse", "alembic",
    "mako", "sqlalchemy", "peewee", "redis", "hiredis", "pika", "celery",
    "kombu", "amqp", "billiard", "vine", "babel", "polib", "humanize",
    "shortuuid", "ulid-py", "nanoid", "bcrypt", "passlib", "argon2-cffi",
]

_SAFE_NAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_ALLOWED_CLEAN_EXTS = (".whl", ".tar.gz", ".zip")


def _safe_filename(text: str) -> str:
    cleaned = _SAFE_NAME_RE.sub("_", text).strip("._-")
    return cleaned[:180] or "sample"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_existing_manifest(path: Path) -> Dict[str, dict]:
    records: Dict[str, dict] = {}
    if not path.exists():
        return records
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            key = rec.get("key")
            if key:
                records[key] = rec
    return records


def _append_manifest(path: Path, record: dict) -> None:
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


_ALLOWED_GITHUB_HOSTS = frozenset({"api.github.com", "raw.githubusercontent.com"})
_ALLOWED_PYPI_HOSTS = frozenset({"pypi.org", "files.pythonhosted.org"})


def _is_trusted_github_https_url(url: str) -> bool:
    parsed = urlparse(url)
    return parsed.scheme == "https" and (parsed.hostname or "").lower() in _ALLOWED_GITHUB_HOSTS


def _is_trusted_pypi_https_url(url: str) -> bool:
    parsed = urlparse(url)
    return parsed.scheme == "https" and (parsed.hostname or "").lower() in _ALLOWED_PYPI_HOSTS


def _is_under_mounted_lexar(path: Path) -> bool:
    """Verify /Volumes/Lexar is mounted and path resolves inside it (component-safe)."""
    lexar = Path("/Volumes/Lexar")
    if not lexar.exists() or not lexar.is_mount():
        return False
    try:
        path.resolve().relative_to(lexar.resolve())
        return True
    except ValueError:
        return False


def _http_get_bytes(
    url: str,
    timeout: int = 30,
    github_api: bool = False,
    max_bytes: Optional[int] = None,
) -> bytes:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"Refusing non-HTTPS URL: {url}")
    headers = {"User-Agent": "TraceTree-Dataset-Fetcher/1.0"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token and _is_trusted_github_https_url(url):
        headers["Authorization"] = f"Bearer {token}"
    if github_api:
        headers["Accept"] = "application/vnd.github+json"
    req = Request(url, headers=headers)
    with urlopen(req, timeout=timeout) as resp:
        if max_bytes is None:
            return resp.read()
        data = resp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"Response exceeded {max_bytes} bytes")
        return data


def _parse_datadog_sample_path(repo_path: str) -> Optional[Tuple[str, str]]:
    """
    Validate and extract (category, package_name) from a DataDog tree path.
    Expected shape: samples/pypi/<category>/<package_name>/.../<file>.zip
    """
    if not repo_path.startswith("samples/pypi/") or not repo_path.endswith(".zip"):
        return None
    if ".." in repo_path.split("/") or repo_path.startswith("/"):
        return None
    parts = repo_path.split("/")
    if len(parts) < 5:
        return None
    category = parts[2]
    package_name = parts[3]
    return category, package_name


def fetch_datadog_pypi_index(timeout: int = 30) -> Tuple[List[Dict[str, str]], Set[str]]:
    """
    Fetch remote listing of encrypted PyPI malware ZIPs via the subtree SHA API
    (2-3 API requests total, avoids root tree truncation). Downloads no malware.
    """
    malicious_names: Set[str] = set()
    try:
        manifest_raw = _http_get_bytes(DATADOG_PYPI_MANIFEST_URL, timeout=timeout, max_bytes=5 * 1024 * 1024)
        manifest = json.loads(manifest_raw.decode("utf-8"))
        if isinstance(manifest, dict):
            for name in manifest.keys():
                malicious_names.add(name.lower().replace("_", "-"))
    except (HTTPError, URLError, OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"WARNING: Could not fetch DataDog manifest.json for dedup: {exc}", file=sys.stderr)

    raw_dir = _http_get_bytes(DATADOG_PYPI_CONTENTS_URL, timeout=timeout, github_api=True, max_bytes=2 * 1024 * 1024)
    subdirs = json.loads(raw_dir.decode("utf-8"))
    entries: List[Dict[str, str]] = []
    for subdir in subdirs:
        if subdir.get("type") != "dir":
            continue
        category = subdir.get("name", "")
        git_url = subdir.get("git_url", "")
        if category not in ("malicious_intent", "compromised_lib") or not git_url:
            continue
        if not _is_trusted_github_https_url(git_url):
            print(f"WARNING: Skipping untrusted git_url for {category}: {git_url}", file=sys.stderr)
            continue
        raw_tree = _http_get_bytes(f"{git_url}?recursive=1", timeout=timeout, github_api=True, max_bytes=20 * 1024 * 1024)
        payload = json.loads(raw_tree.decode("utf-8"))
        if payload.get("truncated"):
            print(f"WARNING: Subtree listing for {category} was truncated.", file=sys.stderr)
        for item in payload.get("tree", []):
            if item.get("type") != "blob":
                continue
            rel_path = item.get("path", "")
            repo_path = f"samples/pypi/{category}/{rel_path}"
            parsed = _parse_datadog_sample_path(repo_path)
            if not parsed:
                continue
            cat, pkg_name = parsed
            malicious_names.add(pkg_name.lower().replace("_", "-"))
            entries.append({
                "repo_path": repo_path,
                "category": cat,
                "package_name": pkg_name,
                "size_hint": str(item.get("size", 0)),
            })
    return entries, malicious_names


def download_malicious_archives(
    entries: List[Dict[str, str]],
    out_dir: Path,
    manifest_path: Path,
    count: int,
    max_per_family: int,
    max_file_bytes: int,
    delay: float,
    timeout: int,
    dry_run: bool,
    shuffle: bool = False,
    seed: int = 42,
    compromised_share: float = 0.0,
) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    if count <= 0:
        print("[malicious] Requested count is 0; skipping selection.")
        return 0
    existing = _load_existing_manifest(manifest_path)

    comp_target = int(round(count * max(0.0, min(0.5, compromised_share)))) if shuffle else count
    if shuffle:
        rng = random.Random(seed)
        mal_intent = [e for e in entries if "malicious_intent" in e["category"]]
        comp_lib = [e for e in entries if "compromised_lib" in e["category"]]
        rng.shuffle(mal_intent)
        rng.shuffle(comp_lib)
        ordered = comp_lib + mal_intent
    else:
        ordered = sorted(
            entries,
            key=lambda e: (0 if "malicious_intent" in e["category"] else 1, e["package_name"].lower(), e["repo_path"]),
        )
    selected: List[Dict[str, str]] = []
    per_family: Dict[str, int] = {}
    comp_selected = 0
    for entry in ordered:
        is_comp = "compromised_lib" in entry["category"]
        if shuffle and is_comp and comp_selected >= comp_target:
            continue
        fam = entry["package_name"].lower().replace("_", "-")
        # Collapse DataDog's synthetic campaign clones (e.g. artifact-lab-3-package-*)
        if fam.startswith("artifact-lab-3-package"):
            fam = "artifact-lab-3-package"
        if int(entry.get("size_hint") or 0) > max_file_bytes:
            continue
        if per_family.get(fam, 0) >= max_per_family:
            continue
        per_family[fam] = per_family.get(fam, 0) + 1
        if is_comp:
            comp_selected += 1
        selected.append(entry)
        if len(selected) >= count:
            break

    print(f"[malicious] Indexed {len(entries)} remote encrypted ZIPs; selected {len(selected)} (max {max_per_family}/family).")
    if dry_run:
        for e in selected[:10]:
            print(f"  [dry-run] {e['repo_path']} ({e['size_hint']} B)")
        return len(selected)

    downloaded = 0
    for idx, entry in enumerate(selected, 1):
        repo_path = entry["repo_path"]
        if repo_path in existing and Path(existing[repo_path].get("local_file", "")).exists():
            print(f"  [{idx}/{len(selected)}] SKIP (exists): {repo_path}")
            downloaded += 1
            continue

        # Save as .zip.encrypted with mode 0600 — never extracted or opened on host
        flat_name = _safe_filename(f"{entry['category']}__{entry['package_name']}__{Path(repo_path).name}")
        if not flat_name.endswith(".encrypted"):
            flat_name += ".encrypted"
        dest = (out_dir / flat_name).resolve()
        if out_dir.resolve() not in dest.parents:
            print(f"  [{idx}/{len(selected)}] SKIP (unsafe path): {repo_path}", file=sys.stderr)
            continue

        raw_url = DATADOG_RAW_BASE + quote(repo_path, safe="/")
        try:
            blob = _http_get_bytes(raw_url, timeout=timeout, max_bytes=max_file_bytes)
            # Write raw encrypted bytes directly with restrictive permissions & no symlink follow
            open_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(dest), open_flags, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(blob)
            sha = _sha256_file(dest)
            _append_manifest(manifest_path, {
                "key": repo_path,
                "label": 1,
                "source": DATADOG_REPO,
                "category": entry["category"],
                "package_name": entry["package_name"],
                "family": entry["package_name"].lower().replace("_", "-"),
                "repo_path": repo_path,
                "local_file": str(dest),
                "size_bytes": len(blob),
                "sha256": sha,
                "encrypted": True,
                "password_note": "infected",
            })
            downloaded += 1
            print(f"  [{idx}/{len(selected)}] SAVED ENCRYPTED ({len(blob)} B): {flat_name}")
        except (HTTPError, URLError, OSError, ValueError) as exc:
            print(f"  [{idx}/{len(selected)}] FAIL {repo_path}: {exc}", file=sys.stderr)
        time.sleep(delay)
    return downloaded


def _pick_pypi_release_file(metadata: dict, sdist_only: bool) -> Optional[dict]:
    """Select the newest matching PyPI release artifact from PyPI JSON metadata without running pip."""
    urls = metadata.get("urls") or []
    if not isinstance(urls, list):
        return None
    wanted_types = ("sdist",) if sdist_only else ("bdist_wheel", "sdist")
    for ptype in wanted_types:
        for item in urls:
            if not isinstance(item, dict) or item.get("yanked"):
                continue
            if item.get("packagetype") != ptype:
                continue
            filename = str(item.get("filename") or "")
            url = str(item.get("url") or "")
            if filename.endswith(_ALLOWED_CLEAN_EXTS) and _is_trusted_pypi_https_url(url):
                return item
    return None


def download_clean_archives(
    out_dir: Path,
    manifest_path: Path,
    malicious_names: Set[str],
    count: int,
    max_file_bytes: int,
    delay: float,
    dry_run: bool,
    sdist_only: bool = False,
    timeout: int = 30,
) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    if count <= 0:
        print("[clean] Requested count is 0; skipping selection.")
        return 0
    existing = _load_existing_manifest(manifest_path)

    # Deduplicate and exclude any name colliding with DataDog malicious list
    candidates: List[str] = []
    seen: Set[str] = set()
    for pkg in CURATED_CLEAN_PYPI:
        norm = pkg.lower().replace("_", "-")
        if norm in seen or norm in malicious_names:
            continue
        seen.add(norm)
        candidates.append(pkg)
        if len(candidates) >= count:
            break

    print(f"[clean] Selected {len(candidates)} benign PyPI packages (deduped vs {len(malicious_names)} malicious names).")
    if dry_run:
        for pkg in candidates[:10]:
            print(f"  [dry-run] pypi-json-fetch {'sdist' if sdist_only else 'wheel/sdist'} {pkg}")
        return len(candidates)

    downloaded = 0
    for idx, pkg in enumerate(candidates, 1):
        if pkg in existing and Path(existing[pkg].get("local_file", "")).exists():
            print(f"  [{idx}/{len(candidates)}] SKIP (exists): {pkg}")
            downloaded += 1
            continue

        # Fetch raw archive bytes straight from PyPI JSON API — NEVER invoke host `pip download`
        # on source archives (avoids running setup.py egg_info on the host, CWE-94).
        meta_url = f"https://pypi.org/pypi/{quote(pkg, safe='')}/json"
        try:
            meta_bytes = _http_get_bytes(meta_url, timeout=timeout, max_bytes=5 * 1024 * 1024)
            metadata = json.loads(meta_bytes.decode("utf-8"))
            artifact = _pick_pypi_release_file(metadata, sdist_only=sdist_only)
            if not artifact:
                print(f"  [{idx}/{len(candidates)}] FAIL {pkg}: no matching {'sdist' if sdist_only else 'release'} artifact on PyPI", file=sys.stderr)
                continue
            filename = _safe_filename(str(artifact["filename"]))
            if not filename.endswith(_ALLOWED_CLEAN_EXTS):
                print(f"  [{idx}/{len(candidates)}] FAIL {pkg}: unexpected filename {filename}", file=sys.stderr)
                continue
            size_hint = int(artifact.get("size") or 0)
            if size_hint > max_file_bytes:
                print(f"  [{idx}/{len(candidates)}] SKIP (too large: {size_hint} B): {pkg}")
                continue
            local_file = (out_dir / filename).resolve()
            if out_dir.resolve() not in local_file.parents:
                print(f"  [{idx}/{len(candidates)}] SKIP (unsafe path): {pkg}", file=sys.stderr)
                continue

            if local_file.exists() and local_file.stat().st_size <= max_file_bytes:
                # Recover archive already saved before a prior crash without re-downloading
                sha = _sha256_file(local_file)
                expected_sha = (artifact.get("digests") or {}).get("sha256", "")
                if expected_sha and sha != expected_sha:
                    blob = _http_get_bytes(str(artifact["url"]), timeout=timeout, max_bytes=max_file_bytes)
                    open_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
                    fd = os.open(str(local_file), open_flags, 0o644)
                    with os.fdopen(fd, "wb") as f:
                        f.write(blob)
                    sha = _sha256_file(local_file)
            else:
                blob = _http_get_bytes(str(artifact["url"]), timeout=timeout, max_bytes=max_file_bytes)
                open_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(str(local_file), open_flags, 0o644)
                with os.fdopen(fd, "wb") as f:
                    f.write(blob)
                sha = _sha256_file(local_file)

            size = local_file.stat().st_size
            _append_manifest(manifest_path, {
                "key": pkg,
                "label": 0,
                "source": "pypi",
                "package_name": pkg,
                "family": pkg.lower().replace("_", "-"),
                "local_file": str(local_file),
                "size_bytes": size,
                "sha256": sha,
                "encrypted": False,
            })
            downloaded += 1
            print(f"  [{idx}/{len(candidates)}] SAVED ({size} B): {local_file.name}")
        except (HTTPError, URLError, OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"  [{idx}/{len(candidates)}] FAIL {pkg}: {exc}", file=sys.stderr)
        time.sleep(delay)
    return downloaded


def write_safety_note(base_dir: Path) -> None:
    note = (
        "TraceTree Raw Training Dataset\n"
        "==============================\n\n"
        "WARNING: raw_malicious/ contains real encrypted malicious PyPI package ZIPs\n"
        "from DataDog/malicious-software-packages-dataset (saved as .zip.encrypted, chmod 0600).\n\n"
        "- Do NOT rename, double-click, unzip, extract, or run them on macOS.\n"
        "- Only pass them into an isolated --network none Docker container during Step 2.\n"
        "- Standard DataDog archive password is 'infected' (used only inside the container).\n"
        "- raw_clean/ holds unmodified PyPI .whl/.tar.gz archives (not installed on host).\n"
    )
    (base_dir / "README_SAFETY.txt").write_text(note, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch raw clean and encrypted malicious PyPI archives to Lexar.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Destination root on /Volumes/Lexar.")
    parser.add_argument("--clean-count", type=int, default=60, help="Number of benign PyPI packages to download.")
    parser.add_argument("--malicious-count", type=int, default=60, help="Number of encrypted malicious PyPI ZIPs to download.")
    parser.add_argument("--max-per-family", type=int, default=1, help="Max malicious versions per package family.")
    parser.add_argument("--max-file-mb", type=int, default=10, help="Skip any single archive larger than this (MB).")
    parser.add_argument("--delay", type=float, default=0.4, help="Seconds to pause between downloads.")
    parser.add_argument("--timeout", type=int, default=30, help="HTTP timeout per request (seconds).")
    parser.add_argument("--skip-clean", action="store_true", help="Skip clean PyPI downloads.")
    parser.add_argument("--skip-malicious", action="store_true", help="Skip malicious DataDog downloads.")
    parser.add_argument("--sdist-only", action="store_true", help="Download clean PyPI .tar.gz sdists instead of wheels (avoids wheel-vs-sdist ML leakage).")
    parser.add_argument("--shuffle", action="store_true", help="Deterministically shuffle malicious samples across all A-Z families (prevents alphabetical clustering).")
    parser.add_argument("--seed", type=int, default=42, help="Seed for --shuffle.")
    parser.add_argument("--compromised-share", type=float, default=0.2, help="Target fraction of compromised_lib samples when --shuffle is enabled (breaks package-size shortcut).")
    parser.add_argument("--dry-run", action="store_true", help="List planned downloads without writing archives.")
    parser.add_argument("--allow-non-lexar", action="store_true", help="Override safety guard refusing non-Lexar paths.")
    args = parser.parse_args()

    if args.clean_count < 0 or args.malicious_count < 0:
        print("ERROR: --clean-count and --malicious-count must be >= 0.", file=sys.stderr)
        return 2

    out_dir = args.out_dir.resolve()
    if not args.allow_non_lexar and not _is_under_mounted_lexar(out_dir):
        print(f"ERROR: Refusing to write raw dataset outside mounted /Volumes/Lexar ({out_dir}).", file=sys.stderr)
        return 2

    out_dir.mkdir(parents=True, exist_ok=True)
    lexar_free_gib = shutil.disk_usage(str(out_dir)).free / 1024**3
    print(f"Destination: {out_dir} ({lexar_free_gib:.1f} GiB free)")
    max_file_bytes = args.max_file_mb * 1024 * 1024

    entries: List[Dict[str, str]] = []
    malicious_names: Set[str] = set()
    if not args.skip_malicious or not args.skip_clean:
        print(f"Fetching remote index from {DATADOG_REPO}...")
        try:
            entries, malicious_names = fetch_datadog_pypi_index(timeout=args.timeout)
        except (HTTPError, URLError, OSError, json.JSONDecodeError) as exc:
            print(f"ERROR: Failed to fetch DataDog tree index: {exc}", file=sys.stderr)
            return 1

    write_safety_note(out_dir)

    mal_n = 0
    if not args.skip_malicious:
        mal_n = download_malicious_archives(
            entries=entries,
            out_dir=out_dir / "raw_malicious",
            manifest_path=out_dir / "manifest_malicious.jsonl",
            count=args.malicious_count,
            max_per_family=args.max_per_family,
            max_file_bytes=max_file_bytes,
            delay=args.delay,
            timeout=args.timeout,
            dry_run=args.dry_run,
            shuffle=args.shuffle,
            seed=args.seed,
            compromised_share=args.compromised_share,
        )

    clean_n = 0
    if not args.skip_clean:
        clean_dir = out_dir / ("raw_clean_sdist" if args.sdist_only else "raw_clean")
        clean_manifest = out_dir / ("manifest_clean_sdist.jsonl" if args.sdist_only else "manifest_clean.jsonl")
        clean_n = download_clean_archives(
            out_dir=clean_dir,
            manifest_path=clean_manifest,
            malicious_names=malicious_names,
            count=args.clean_count,
            max_file_bytes=max_file_bytes,
            delay=args.delay,
            dry_run=args.dry_run,
            sdist_only=args.sdist_only,
            timeout=args.timeout,
        )

    print("=" * 60)
    print(f"Done. Clean={clean_n} | Malicious(encrypted)={mal_n} | Root={out_dir}")
    print("Nothing was unzipped, extracted, opened, or executed on the host.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
