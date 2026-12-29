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


@dataclass(frozen=True)
class Target:
    ecosystem: str
    name: str

    @property
    def spec(self) -> str:
        return f"{self.ecosystem}:{self.name}"


def parse_spec(spec: str) -> Target:
    """Parse one ``ecosystem:name`` spec; bare names default to npm."""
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
            return Target(eco, name)
    # No recognised prefix -> treat the whole thing as an npm package.
    return Target("npm", spec)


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
    names: List[str] = []
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        names.extend((data.get(key) or {}).keys())
    return [Target("npm", n) for n in _dedupe(names)]


def _from_package_lock(p: Path) -> List[Target]:
    data = json.loads(p.read_text(encoding="utf-8"))
    names: List[str] = []
    # lockfile v2/v3: "packages" keyed by "node_modules/<name>"
    for key in (data.get("packages") or {}):
        if key.startswith("node_modules/"):
            names.append(key.split("node_modules/", 1)[1])
    # lockfile v1: "dependencies" mapping
    names.extend((data.get("dependencies") or {}).keys())
    return [Target("npm", n) for n in _dedupe(names) if n]


def _from_requirements(p: Path) -> List[Target]:
    names: List[str] = []
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):  # skip -r/-e/--options
            continue
        m = _REQ_RE.match(line)
        if m:
            names.append(m.group(1))
    return [Target("pypi", n) for n in _dedupe(names)]


def _dedupe(items: List[str]) -> List[str]:
    seen: set[str] = set()
    out: List[str] = []
    for i in items:
        if i and i not in seen:
            seen.add(i)
            out.append(i)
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
    # de-dupe on (ecosystem, name)
    seen: set[tuple[str, str]] = set()
    uniq: List[Target] = []
    for t in out:
        k = (t.ecosystem, t.name)
        if k not in seen:
            seen.add(k)
            uniq.append(t)
    return uniq
