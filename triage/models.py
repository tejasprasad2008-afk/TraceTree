"""Core data types for the triage layer.

Everything a scorer needs lives on :class:`PackageMeta`, a registry-agnostic
normalization of the raw npm / PyPI metadata. Scorers are pure functions of a
``PackageMeta`` and never touch the network, so they are trivially unit
testable with hand-built fixtures.
"""
from __future__ import annotations

import shlex
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Optional

# Registries we understand. ``registry`` -> detonation ``--type``.
REGISTRY_NPM = "npm"
REGISTRY_PYPI = "pypi"

# Maps a triage registry id onto the engine's ``twig analyze --type`` value.
_ENGINE_TYPE = {REGISTRY_NPM: "npm", REGISTRY_PYPI: "pip"}


@dataclass
class Signal:
    """Result of running one scorer against a package.

    A scorer is pure and returns exactly one ``Signal``. ``hit`` is whether
    the heuristic fired; ``weight`` is the (positive) contribution to the
    candidate score *when it fires* (0 otherwise); ``reason`` is a short,
    human-readable justification suitable for an analyst receipt.
    """

    name: str
    hit: bool
    weight: float
    reason: str = ""

    @property
    def score(self) -> float:
        """Weight if the signal fired, else 0."""
        return self.weight if self.hit else 0.0


@dataclass
class PackageMeta:
    """Normalized, registry-agnostic metadata for a single package.

    Built by :mod:`triage.fetchers` from the raw registry JSON. All fields are
    optional/defaulted so a partial response (or an offline fixture) still
    produces a usable object -- scorers degrade gracefully on missing data.
    """

    name: str
    registry: str
    version: str = ""
    description: str = ""
    keywords: list[str] = field(default_factory=list)
    readme: str = ""
    # Runtime dependency *names* only (versions stripped).
    dependencies: list[str] = field(default_factory=list)
    # First time this package was ever published (any version), UTC.
    first_published: Optional[datetime] = None
    # Total number of published versions (a proxy for maintainer history).
    num_versions: int = 0
    # Downloads in the last week (0 if unknown).
    downloads_last_week: int = 0
    # Maintainer account handles, where the registry exposes them.
    maintainers: list[str] = field(default_factory=list)
    # Does the package declare an executable entrypoint (bin / console_scripts)?
    has_executable: bool = False
    # Anything the fetcher could not normalize, kept for debugging.
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def age_days(self) -> Optional[float]:
        """Days since first publication, or None if unknown."""
        if self.first_published is None:
            return None
        now = datetime.now(timezone.utc)
        published = self.first_published
        if published.tzinfo is None:
            published = published.replace(tzinfo=timezone.utc)
        return (now - published).total_seconds() / 86400.0

    @property
    def text_blob(self) -> str:
        """Lower-cased description + keywords + readme, for keyword scans."""
        parts = [self.description, " ".join(self.keywords), self.readme]
        return " ".join(p for p in parts if p).lower()


@dataclass
class Candidate:
    """A scored package: the triage layer's output unit.

    The detonation engine only needs ``name`` + ``registry`` + ``version`` to
    act. The rest is analyst-facing explanation and ranking.
    """

    name: str
    registry: str
    version: str = ""
    first_published: Optional[datetime] = None
    downloads_last_week: int = 0
    signals_hit: list[str] = field(default_factory=list)
    score: float = 0.0
    reasons: list[str] = field(default_factory=list)

    @property
    def detonate_type(self) -> str:
        """The ``twig analyze --type`` value for this registry."""
        return _ENGINE_TYPE.get(self.registry, self.registry)

    @property
    def detonate_target(self) -> str:
        """Version-pinned target spec so the engine detonates *this* release.

        npm uses ``name@version``, PyPI uses ``name==version``. Falls back to
        the bare name when no version is known (so the command stays valid).
        """
        if not self.version:
            return self.name
        if self.registry == REGISTRY_NPM:
            return f"{self.name}@{self.version}"
        if self.registry == REGISTRY_PYPI:
            return f"{self.name}=={self.version}"
        return self.name

    @property
    def detonate_cmd(self) -> str:
        """A ready-to-run, shell-safe detonation command for the engine.

        Built with ``shlex.join`` so an arbitrary-but-valid version string is
        quoted. PEP 440 allows ``!`` (epoch, e.g. ``1!2.0``), which an
        interactive Bash would otherwise treat as history expansion. Version
        pinning (``detonate_target``) is unchanged -- only the quoting differs.
        """
        return shlex.join(
            ["twig", "analyze", self.detonate_target, "--type", self.detonate_type]
        )

    def to_dict(self) -> dict[str, Any]:
        """JSON-serializable form, in the exact shape the engine consumes."""
        d = asdict(self)
        d["first_published"] = (
            self.first_published.isoformat() if self.first_published else None
        )
        # Convenience handoff fields (see triage/README.md).
        d["detonate_type"] = self.detonate_type
        d["detonate_cmd"] = self.detonate_cmd
        return d
