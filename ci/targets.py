"""Resolve CI inputs into a concrete list of detonation targets.

A *target* is ``(ecosystem, name)`` where ecosystem is one of ``npm``,
``pypi`` or ``local``.  Inputs can be:

  * explicit specs on the command line:  ``npm:left-pad``, ``pypi:requests``,
    ``local:./servers/my-mcp``  (a bare spec with no prefix defaults to npm);
  * a list file (``--list-file``): one spec per line, ``#`` comments allowed;
  * a dependency manifest (``--manifest``): ``package.json`` /
    ``package-lock.json`` (npm) or ``requirements.txt`` (pypi).  Manifest
    parsing is intentionally simple — it reads *declared* dependencies.  A
    real PR gate usually passes only the *added/changed* deps (see the example
    workflow), which keeps detonation cost bounded.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List

_ECOSYSTEMS = ("npm", "pypi", "local")
# requirements line: "name==1.2.3", "name>=1.0", "name[extra]~=2", "name"
_REQ_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:[=<>!~;].*)?$")


# Looks like a plain npm version or range we can safely append as name@version
# ("1.2.3", "^1.0", "~2", ">=1.0.0", "1.2.3-beta.1").  Ranges carrying a scheme
# ("npm:alias@1", "file:..", "git+https:..", "workspace:*") or whitespace are
# dropped — detonating the declared name at the registry default is safer than
# passing an uninstallable spec.
_VERSION_OK_RE = re.compile(r"^[A-Za-z0-9._\-+^~>=<*| ]+$")


def _clean_version(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    v = value.strip()
    if not v or ":" in v or "/" in v or any(c.isspace() for c in v):
        return None
    return v if _VERSION_OK_RE.match(v) else None


@dataclass(frozen=True)
class Target:
    ecosystem: str
    name: str
    version: str | None = None

    @property
    def spec(self) -> str:
        if self.version:
            return f"{self.ecosystem}:{self.name}@{self.version}"
        return f"{self.ecosystem}:{self.name}"


def _split_npm_version(remainder: str) -> tuple[str, str | None]:
    """Split ``name[@version]`` keeping a leading-@ scope intact.

    ``left-pad@2.0.0``        -> ("left-pad", "2.0.0")
    ``@scope/pkg@1.0.0``      -> ("@scope/pkg", "1.0.0")
    ``@scope/pkg``            -> ("@scope/pkg", None)
    """
    at = remainder.rfind("@")
    if at > 0:  # an '@' past position 0 is a version separator, not the scope
        return remainder[:at], remainder[at + 1 :] or None
    return remainder, None


def parse_spec(spec: str) -> Target:
    """Parse one ``ecosystem:name[@version]`` spec; bare names default to npm."""
    spec = spec.strip()
    if not spec:
        raise ValueError("empty target spec")
    if ":" in spec:
        eco, _, name = spec.partition(":")
        eco = eco.lower()
        # Scoped npm packages ("@scope/pkg") contain no colon, so a colon here
        # is always an ecosystem prefix — unless it's a Windows-style path.
        if eco in _ECOSYSTEMS:
            name = name.strip()
            if not name:
                raise ValueError(f"spec {spec!r} has no package name")
            if eco == "npm":
                pkg, ver = _split_npm_version(name)
                return Target("npm", pkg, ver)
            return Target(eco, name)
    # No recognised prefix -> treat the whole thing as an npm package.
    pkg, ver = _split_npm_version(spec)
    return Target("npm", pkg, ver)


def from_list_file(path: str | Path) -> List[Target]:
    targets: List[Target] = []
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            targets.append(parse_spec(line))
    return targets


def from_manifest(path: str | Path) -> List[Target]:
    p = Path(path)
    name = p.name.lower()
    if name in ("package.json",):
        return _from_package_json(p)
    if name in ("package-lock.json",):
        return _from_package_lock(p)
    if name.endswith(".txt") or name in ("requirements.txt",):
        return _from_requirements(p)
    raise ValueError(f"unsupported manifest: {p.name}")


def _from_package_json(p: Path) -> List[Target]:
    data = json.loads(p.read_text(encoding="utf-8"))
    out: List[Target] = []
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, rng in (data.get(key) or {}).items():
            out.append(Target("npm", name, _clean_version(rng)))
    return _dedupe_targets(out)


def _lock_component(key: str) -> str:
    """Return the installed package name from a lockfile v2/v3 package key.

    ``node_modules/outer/node_modules/@scope/inner`` -> ``@scope/inner``
    (the final ``node_modules/`` segment, scoped name preserved).
    """
    marker = "node_modules/"
    idx = key.rfind(marker)
    return key[idx + len(marker) :] if idx != -1 else key


def _from_package_lock(p: Path) -> List[Target]:
    data = json.loads(p.read_text(encoding="utf-8"))
    out: List[Target] = []
    # lockfile v2/v3: "packages" keyed by "node_modules/<...>/<name>"
    for key, meta in (data.get("packages") or {}).items():
        if not key.startswith("node_modules/"):
            continue
        name = _lock_component(key)
        ver = _clean_version((meta or {}).get("version")) if isinstance(meta, dict) else None
        if name:
            out.append(Target("npm", name, ver))
    # lockfile v1: "dependencies" mapping with resolved ".version", nested
    # recursively (outer -> its own "dependencies" -> inner, ...).
    _walk_v1_deps(data.get("dependencies"), out)
    return _dedupe_targets(out)


def _walk_v1_deps(deps: object, out: List[Target]) -> None:
    if not isinstance(deps, dict):
        return
    for name, meta in deps.items():
        if not name:
            continue
        if isinstance(meta, dict):
            out.append(Target("npm", name, _clean_version(meta.get("version"))))
            _walk_v1_deps(meta.get("dependencies"), out)
        else:
            out.append(Target("npm", name, None))


def _from_requirements(p: Path) -> List[Target]:
    names: List[str] = []
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):  # skip -r/-e/--options
            continue
        m = _REQ_RE.match(line)
        if m:
            names.append(m.group(1))
    return _dedupe_targets([Target("pypi", n) for n in names])


def _dedupe_targets(items: List[Target]) -> List[Target]:
    """De-dupe on (ecosystem, name, version); keep first occurrence/order."""
    seen: set[tuple[str, str, str | None]] = set()
    out: List[Target] = []
    for t in items:
        k = (t.ecosystem, t.name, t.version)
        if t.name and k not in seen:
            seen.add(k)
            out.append(t)
    return out


def resolve_targets(
    specs: List[str] | None = None,
    list_file: str | None = None,
    manifest: str | None = None,
) -> List[Target]:
    """Merge every input source into one de-duplicated target list."""
    out: List[Target] = []
    for s in specs or []:
        out.append(parse_spec(s))
    if list_file:
        out.extend(from_list_file(list_file))
    if manifest:
        out.extend(from_manifest(manifest))
    return _dedupe_targets(out)
