"""Read-only metadata fetchers for npm and PyPI.

**Read-only by construction**: these functions GET public JSON metadata from
the registries and nothing else. They never download tarballs/wheels, never
execute package code, and never send any user-identifying information. Fetched
JSON is normalized into :class:`~triage.models.PackageMeta` for the scorers.

Politeness:
    * a short request timeout (default 10s),
    * a simple on-disk JSON cache (so re-runs don't re-hit the APIs),
    * a generic, non-identifying User-Agent.

Free public endpoints used:
    npm  : https://registry.npmjs.org/<pkg>
           https://api.npmjs.org/downloads/point/last-week/<pkg>
    PyPI : https://pypi.org/pypi/<pkg>/json
           https://pypistats.org/api/packages/<pkg>/recent
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote

import requests

from triage.models import (
    REGISTRY_NPM,
    REGISTRY_PYPI,
    PackageMeta,
)

# Deliberately generic: no personal data, no project name, no email.
USER_AGENT = "tracetree-triage/0.1 (+security-research; read-only metadata)"
DEFAULT_TIMEOUT = 10.0
# Per-user, so another local user cannot pre-create *our* cache dir name and
# win the ownership check below.
_UID_SUFFIX = getattr(os, "getuid", lambda: "u")()
DEFAULT_CACHE_DIR = (
    Path(tempfile.gettempdir()) / f"tracetree-triage-cache-{_UID_SUFFIX}"
)
# Default cache freshness: 6 hours. Metadata changes slowly; this keeps runs
# polite without serving badly stale download counts.
DEFAULT_CACHE_TTL = 6 * 3600


class FetchError(RuntimeError):
    """Raised when a registry request fails or returns unusable data."""


def _ensure_private_dir(path: Path) -> Optional[Path]:
    """Return a safe, owner-only (0700) cache dir, or None to disable caching.

    Rejects a symlink, a dir we do not own, or one we cannot tighten to 0700.
    This stops another local user from pre-creating the (predictable) cache
    directory world-writable and planting symlinks inside it.
    """
    try:
        if path.is_symlink():
            return None
        try:
            path.mkdir(parents=True, mode=0o700)
        except FileExistsError:
            pass
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return None
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            return None  # someone else owns it -> untrusted
        if st.st_mode & 0o077:
            os.chmod(path, 0o700)
            if path.lstat().st_mode & 0o077:
                return None
        return path
    except OSError:
        return None


class RegistryClient:
    """Thin, polite HTTP client with an on-disk JSON cache.

    One instance per run. ``session`` is injectable so tests can pass a fake
    that returns fixtures without any real network.
    """

    def __init__(
        self,
        *,
        session: Optional[Any] = None,
        timeout: float = DEFAULT_TIMEOUT,
        cache_dir: Optional[Path] = DEFAULT_CACHE_DIR,
        cache_ttl: float = DEFAULT_CACHE_TTL,
    ) -> None:
        self.timeout = timeout
        self.cache_ttl = cache_ttl
        # Validate/lock down the cache dir; None disables caching safely.
        self.cache_dir = _ensure_private_dir(Path(cache_dir)) if cache_dir else None
        if session is not None:
            self.session = session
        else:
            self.session = requests.Session()
            self.session.headers.update({"User-Agent": USER_AGENT})

    def _cache_path(self, url: str) -> Optional[Path]:
        if not self.cache_dir:
            return None
        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:32]
        return self.cache_dir / f"{digest}.json"

    def _read_cache(self, url: str) -> Optional[Any]:
        path = self._cache_path(url)
        if not path:
            return None
        # O_NOFOLLOW: a symlink planted at the cache filename raises instead of
        # being followed, so we never read through an attacker-controlled link.
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path, flags)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if self.cache_ttl and (time.time() - st.st_mtime) > self.cache_ttl:
                return None
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                return json.loads(fh.read())
        except (OSError, ValueError):
            return None
        finally:
            # fdopen closes fd on success; guard the early-return/TTL path.
            try:
                os.close(fd)
            except OSError:
                pass

    def _write_cache(self, url: str, data: Any) -> None:
        path = self._cache_path(url)
        if not path:
            return
        try:
            payload = json.dumps(data)
        except TypeError:
            return  # unserializable; skip silently (cache is best-effort)
        # Atomic + no-follow: write a fresh 0600 temp file we own in the 0700
        # cache dir (mkstemp uses O_CREAT|O_EXCL, never follows a symlink),
        # then rename over the target (os.replace removes any planted symlink
        # at the name rather than writing through it).
        tmp_fd = tmp_name = None
        try:
            tmp_fd, tmp_name = tempfile.mkstemp(
                dir=str(self.cache_dir), suffix=".tmp"
            )
            with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
                tmp_fd = None  # now owned by fh
                fh.write(payload)
            os.replace(tmp_name, path)
            tmp_name = None
        except OSError:
            pass  # cache is best-effort; never fail a run over it
        finally:
            if tmp_fd is not None:
                try:
                    os.close(tmp_fd)
                except OSError:
                    pass
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass

    def get_json(self, url: str, *, allow_404: bool = False) -> Optional[Any]:
        """GET JSON with cache. Returns None on 404 when ``allow_404``."""
        cached = self._read_cache(url)
        if cached is not None:
            return cached
        try:
            resp = self.session.get(url, timeout=self.timeout)
        except requests.RequestException as exc:  # network / DNS / timeout
            raise FetchError(f"request failed for {url}: {exc}") from exc
        if resp.status_code == 404 and allow_404:
            return None
        if resp.status_code != 200:
            raise FetchError(f"{url} returned HTTP {resp.status_code}")
        try:
            data = resp.json()
        except ValueError as exc:
            raise FetchError(f"{url} returned non-JSON body") from exc
        self._write_cache(url, data)
        return data


# --- parsing helpers --------------------------------------------------------

def _parse_iso(value: str) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp (registry-style) to aware UTC datetime."""
    if not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


# "pkg (>=1.0); extra == 'dev'" -> "pkg"   (PEP 508 requirement -> bare name)
_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9._-]+)")


def _pep508_name(requirement: str) -> Optional[str]:
    """Bare dependency name from a PEP 508 requirement string.

    Returns None for requirements gated behind an ``extra`` marker: those are
    *optional* (installed only with ``pkg[extra]``), not runtime dependencies,
    so counting them would wrongly trip the bait / mismatch scorers (which
    PackageMeta documents as runtime-only).
    """
    name_part, sep, marker = (requirement or "").partition(";")
    m = _REQ_NAME.match(name_part)
    if not m:
        return None
    if sep and "extra" in marker:
        return None  # extra-gated optional dependency, not runtime
    return m.group(1)


# --- npm --------------------------------------------------------------------

def normalize_npm(doc: dict, downloads: int = 0) -> PackageMeta:
    """Normalize a registry.npmjs.org document into PackageMeta."""
    if not isinstance(doc, dict):
        raise FetchError("npm response is not a JSON object")
    name = doc.get("name", "") if isinstance(doc.get("name"), str) else ""
    dist_tags = doc.get("dist-tags")
    latest = dist_tags.get("latest", "") if isinstance(dist_tags, dict) else ""
    versions = doc.get("versions")
    if not isinstance(versions, dict):
        versions = {}
    latest_doc = versions.get(latest, {})
    if not isinstance(latest_doc, dict):
        latest_doc = {}

    time_field = doc.get("time")
    created = time_field.get("created", "") if isinstance(time_field, dict) else ""
    first_published = _parse_iso(created)

    deps = latest_doc.get("dependencies") or {}
    dependencies = sorted(deps.keys()) if isinstance(deps, dict) else []

    keywords = doc.get("keywords") or latest_doc.get("keywords") or []
    if not isinstance(keywords, list):
        keywords = []

    maint = doc.get("maintainers") or []
    if not isinstance(maint, list):
        maint = []
    maintainers = [
        m.get("name", "") for m in maint if isinstance(m, dict) and m.get("name")
    ]

    has_executable = bool(latest_doc.get("bin"))

    return PackageMeta(
        name=name,
        registry=REGISTRY_NPM,
        version=latest,
        description=doc.get("description", "") or latest_doc.get("description", ""),
        keywords=[str(k) for k in keywords],
        readme=str(doc.get("readme", "") or ""),
        dependencies=dependencies,
        first_published=first_published,
        num_versions=len(versions) if isinstance(versions, dict) else 0,
        downloads_last_week=int(downloads or 0),
        maintainers=maintainers,
        has_executable=has_executable,
    )


def fetch_npm(name: str, client: RegistryClient) -> PackageMeta:
    """Fetch + normalize npm metadata (registry doc + weekly downloads)."""
    enc = quote(name, safe="@/")
    doc = client.get_json(f"https://registry.npmjs.org/{enc}", allow_404=True)
    if doc is None:
        raise FetchError(f"npm package not found: {name}")
    downloads = 0
    try:
        dl = client.get_json(
            f"https://api.npmjs.org/downloads/point/last-week/{enc}",
            allow_404=True,
        )
        if isinstance(dl, dict):
            downloads = int(dl.get("downloads", 0) or 0)
    except FetchError:
        pass  # downloads are optional; absence just means no spike signal
    return normalize_npm(doc, downloads)


# --- PyPI -------------------------------------------------------------------

def normalize_pypi(doc: dict, downloads: int = 0) -> PackageMeta:
    """Normalize a pypi.org/pypi/<pkg>/json document into PackageMeta."""
    if not isinstance(doc, dict):
        raise FetchError("PyPI response is not a JSON object")
    info = doc.get("info")
    if not isinstance(info, dict):
        raise FetchError("PyPI response has no 'info' object")
    name = info.get("name", "") if isinstance(info.get("name"), str) else ""

    # keywords: PyPI stores a comma/space-separated string.
    kw_raw = info.get("keywords") or ""
    if not isinstance(kw_raw, (str, list)):
        kw_raw = ""
    if isinstance(kw_raw, list):
        keywords = [str(k) for k in kw_raw]
    else:
        keywords = [k.strip() for k in re.split(r"[,\s]+", kw_raw) if k.strip()]

    requires = info.get("requires_dist") or []
    dependencies = sorted(
        {n for r in requires if (n := _pep508_name(r))}
    ) if isinstance(requires, list) else []

    # First publish = earliest upload across all releases.
    first_published: Optional[datetime] = None
    releases = doc.get("releases") or {}
    if isinstance(releases, dict):
        for files in releases.values():
            if not isinstance(files, list):
                continue
            for f in files:
                if not isinstance(f, dict):
                    continue
                ts = _parse_iso(f.get("upload_time_iso_8601", "")
                                or f.get("upload_time", ""))
                if ts and (first_published is None or ts < first_published):
                    first_published = ts

    return PackageMeta(
        name=name,
        registry=REGISTRY_PYPI,
        version=info.get("version", ""),
        description=info.get("summary", "") or "",
        keywords=keywords,
        readme=str(info.get("description", "") or ""),
        dependencies=dependencies,
        first_published=first_published,
        num_versions=len(releases) if isinstance(releases, dict) else 0,
        downloads_last_week=int(downloads or 0),
        maintainers=[info.get("author", "")] if info.get("author") else [],
        # PyPI JSON does not expose console_scripts; left False by default.
        has_executable=False,
    )


def fetch_pypi(name: str, client: RegistryClient) -> PackageMeta:
    """Fetch + normalize PyPI metadata (JSON + pypistats weekly downloads)."""
    doc = client.get_json(f"https://pypi.org/pypi/{quote(name)}/json",
                          allow_404=True)
    if doc is None:
        raise FetchError(f"PyPI package not found: {name}")
    downloads = 0
    try:
        stats = client.get_json(
            f"https://pypistats.org/api/packages/{quote(name.lower())}/recent",
            allow_404=True,
        )
        if isinstance(stats, dict):
            downloads = int((stats.get("data") or {}).get("last_week", 0) or 0)
    except FetchError:
        pass  # stats endpoint is optional
    return normalize_pypi(doc, downloads)


# --- dispatch ---------------------------------------------------------------

_FETCHERS = {REGISTRY_NPM: fetch_npm, REGISTRY_PYPI: fetch_pypi}


def fetch_meta(name: str, registry: str, client: RegistryClient) -> PackageMeta:
    """Fetch + normalize metadata for ``name`` on ``registry``."""
    try:
        fetcher = _FETCHERS[registry]
    except KeyError:
        raise FetchError(f"unknown registry: {registry!r}") from None
    return fetcher(name, client)
