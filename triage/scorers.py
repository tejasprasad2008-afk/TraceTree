"""The four triage scorers.

Each scorer is a **pure** function ``(PackageMeta, ...) -> Signal``. No
network, no global state, no I/O -- so they are directly unit-testable with
hand-built :class:`~triage.models.PackageMeta` fixtures.

A scorer answers one question and returns a :class:`~triage.models.Signal`
with ``hit`` (did the heuristic fire), ``weight`` (score contribution when it
fires), and ``reason`` (analyst-facing justification). None of these decide
maliciousness; they only estimate "worth detonating".
"""
from __future__ import annotations

import re

from triage.models import REGISTRY_PYPI, PackageMeta, Signal
from triage.typosquat_data import top_names

# --- signal names (stable ids used in Candidate.signals_hit) ----------------
SIG_NEW_MAINTAINER_SPIKE = "new_maintainer_spike"
SIG_BAIT_KEYWORDS = "bait_keywords"
SIG_README_DEPS_MISMATCH = "readme_deps_mismatch"
SIG_TYPOSQUAT = "typosquat"

# --- vocab ------------------------------------------------------------------

# "Too good to be true" marketing that pairs with abuse/credential theft.
BAIT_TERMS = [
    "free-api", "free api", "unlimited", "bypass", "no-key", "no key",
    "nokey", "no-auth", "without api key", "pro-unlocked", "pro unlocked",
    "premium-free", "free-premium", "free premium", "unlocked", "cracked",
    "keygen", "serial key", "activation key", "100% free", "fully free",
    "no login", "no signup", "no-signup", "hack", "undetected", "stealth",
]

# Outbound-network capable libraries (dep names), per ecosystem + generic.
NETWORK_DEPS = {
    # npm
    "axios", "node-fetch", "got", "request", "superagent", "undici", "ws",
    "request-promise", "needle", "phin", "isomorphic-fetch", "cross-fetch",
    # pypi
    "requests", "httpx", "aiohttp", "urllib3", "urllib", "pycurl", "websocket",
    "websockets", "tornado", "treq", "grequests",
}

# Filesystem-heavy libraries (dep names).
FILESYSTEM_DEPS = {
    "fs-extra", "graceful-fs", "glob", "chokidar", "mkdirp", "rimraf",
    "watchpack", "shelljs", "pathlib", "watchdog", "send2trash",
}

# Child-process / shell execution libraries (dep names).
EXEC_DEPS = {
    "child_process", "execa", "cross-spawn", "shelljs", "node-pty", "pty",
    "subprocess", "pexpect", "sarge", "sh", "plumbum", "invoke",
}

# Trivial-utility self-description markers: a package that *claims* to be one
# of these has no business pulling networking / exec dependencies.
TRIVIAL_MARKERS = [
    "date formatter", "format date", "date format", "color picker",
    "colour picker", "pick a color", "left pad", "left-pad", "pad a string",
    "is odd", "is-odd", "is even", "is-even", "slugify", "slug", "uuid",
    "random number", "capitalize", "title case", "camelcase", "kebab case",
    "snake case", "string case", "trim whitespace", "pluralize", "singular",
    "hex to rgb", "rgb to hex", "lorem ipsum", "placeholder text",
    "greeting", "hello world", "add two numbers", "sum of", "math helper",
    "format bytes", "humanize", "slugger", "emoji", "ascii art",
]


# --- helpers ----------------------------------------------------------------

def levenshtein(a: str, b: str) -> int:
    """Damerau-Levenshtein (optimal string alignment) edit distance.

    Like classic Levenshtein but counts an adjacent transposition as a single
    edit -- the single most common typosquat trick (``axios`` -> ``axois``),
    which plain Levenshtein would score as 2. O(len(a)*len(b)).
    """
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    la, lb = len(a), len(b)
    # Full matrix (OSA needs the row two back for transpositions).
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(
                d[i - 1][j] + 1,       # deletion
                d[i][j - 1] + 1,       # insertion
                d[i - 1][j - 1] + cost,  # substitution
            )
            if (i > 1 and j > 1
                    and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]):
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)  # transposition
    return d[la][lb]


def _bare_name(name: str) -> str:
    """Strip an npm scope (``@scope/pkg`` -> ``pkg``) and lower-case."""
    n = name.lower()
    if n.startswith("@") and "/" in n:
        n = n.split("/", 1)[1]
    return n


# PEP 503: runs of ``. _ -`` are equivalent and collapse to a single ``-``.
_PYPI_SEP = re.compile(r"[-_.]+")


def _norm_name(name: str, registry: str) -> str:
    """Registry-aware name normalization for the typosquat compare.

    npm: scope-strip + lower-case only. PyPI: additionally collapse runs of
    ``. _ -`` to ``-`` (PEP 503), so ``python_dateutil`` and
    ``python-dateutil`` are the *same* name, not a typosquat.
    """
    n = _bare_name(name)
    if registry == REGISTRY_PYPI:
        n = _PYPI_SEP.sub("-", n).strip("-")
    return n


def _matched(terms: list[str], blob: str) -> list[str]:
    return [t for t in terms if t in blob]


def _dep_hits(deps: list[str], vocab: set[str]) -> list[str]:
    low = {d.lower() for d in deps}
    return sorted(low & vocab)


# --- scorers ----------------------------------------------------------------

def score_new_maintainer_spike(
    meta: PackageMeta,
    *,
    max_age_days: float = 30.0,
    max_versions: int = 3,
    min_downloads: int = 1000,
    weight: float = 3.0,
) -> Signal:
    """New package + sparse history + already-high downloads.

    A legitimate brand-new package rarely has thousands of weekly downloads
    within its first month. The free registry metadata does not expose
    maintainer account age directly, so we approximate "brand-new / low-history
    maintainer" with *package* newness (first publish inside ``max_age_days``)
    **and** a sparse version history (``<= max_versions`` published versions),
    paired with an unexplained download spike (``>= min_downloads``/week).
    """
    age = meta.age_days
    if age is None:
        return Signal(SIG_NEW_MAINTAINER_SPIKE, False, weight,
                      "no publish date available")
    fresh = 0 <= age <= max_age_days
    sparse = meta.num_versions <= max_versions
    spike = meta.downloads_last_week >= min_downloads
    hit = fresh and sparse and spike
    if not hit:
        return Signal(
            SIG_NEW_MAINTAINER_SPIKE, False, weight,
            f"age={age:.0f}d versions={meta.num_versions} "
            f"dls={meta.downloads_last_week} (needs <= {max_age_days:.0f}d, "
            f"<= {max_versions} versions, >= {min_downloads} dls)",
        )
    return Signal(
        SIG_NEW_MAINTAINER_SPIKE, True, weight,
        f"published {age:.0f}d ago with only {meta.num_versions} version(s) "
        f"but {meta.downloads_last_week} downloads/week -- unexplained spike "
        f"for a package with no maintainer history",
    )


def score_bait_keywords(meta: PackageMeta, *, weight: float = 2.5) -> Signal:
    """Bait marketing paired with network/exec capability.

    README / description / keywords advertising "free-api", "unlimited",
    "bypass", "no-key", "pro-unlocked" etc. is only interesting when the
    package can actually *do* something with stolen traffic: an executable
    entrypoint (stdio execution) or an outbound-network dependency. Bait text
    alone is noise; bait + capability is a candidate.
    """
    blob = meta.text_blob
    bait = _matched(BAIT_TERMS, blob)
    net = _dep_hits(meta.dependencies, NETWORK_DEPS)
    capability = []
    if meta.has_executable:
        capability.append("executable-entrypoint")
    if net:
        capability.append("network-deps(" + ",".join(net) + ")")
    hit = bool(bait) and bool(capability)
    if not hit:
        reason = (f"bait={bait or 'none'} capability={capability or 'none'} "
                  "(needs both)")
        return Signal(SIG_BAIT_KEYWORDS, False, weight, reason)
    return Signal(
        SIG_BAIT_KEYWORDS, True, weight,
        f"bait keywords {bait} paired with {capability}",
    )


def score_readme_deps_mismatch(
    meta: PackageMeta, *, weight: float = 2.0
) -> Signal:
    """Trivial-utility README but networking / fs / exec dependencies.

    If the package *describes itself* as a trivial utility (date formatter,
    color picker, is-odd...) yet its manifest pulls networking, filesystem, or
    child-process libraries, the stated purpose and the declared capability
    disagree -- a classic trojan-utility shape.
    """
    blob = meta.text_blob
    markers = _matched(TRIVIAL_MARKERS, blob)
    net = _dep_hits(meta.dependencies, NETWORK_DEPS)
    fs = _dep_hits(meta.dependencies, FILESYSTEM_DEPS)
    exe = _dep_hits(meta.dependencies, EXEC_DEPS)
    risky = net + fs + exe
    hit = bool(markers) and bool(risky)
    if not hit:
        return Signal(
            SIG_README_DEPS_MISMATCH, False, weight,
            f"trivial-markers={markers or 'none'} risky-deps={risky or 'none'} "
            "(needs both)",
        )
    kinds = []
    if net:
        kinds.append("network=" + ",".join(net))
    if fs:
        kinds.append("filesystem=" + ",".join(fs))
    if exe:
        kinds.append("exec=" + ",".join(exe))
    return Signal(
        SIG_README_DEPS_MISMATCH, True, weight,
        f"README reads as a trivial utility ({markers}) but manifest pulls "
        f"{'; '.join(kinds)}",
    )


def score_typosquat(
    meta: PackageMeta, *, max_distance: int = 2, weight: float = 3.0
) -> Signal:
    """Name within small edit distance of a bundled top-popular name.

    Distance 1 is weighted full; distance 2 at half (more false positives).
    An exact match is *not* a typosquat (it is the real package), so it never
    fires. Very short names (< 4 chars) are skipped to curb noise.
    """
    bare = _norm_name(meta.name, meta.registry)
    if len(bare) < 4:
        return Signal(SIG_TYPOSQUAT, False, weight, "name too short to judge")
    best_target = None
    best_dist = max_distance + 1
    for target in top_names(meta.registry):
        t = _norm_name(target, meta.registry)
        if t == bare:
            return Signal(SIG_TYPOSQUAT, False, weight,
                          f"exact match of popular '{target}' (not a squat)")
        d = levenshtein(bare, t)
        if d < best_dist:
            best_dist, best_target = d, target
    if best_target is None or best_dist > max_distance:
        return Signal(SIG_TYPOSQUAT, False, weight,
                      "no popular name within edit distance")
    # Full weight at distance 1, half at distance 2.
    scaled = weight if best_dist == 1 else weight / 2.0
    return Signal(
        SIG_TYPOSQUAT, True, scaled,
        f"name '{meta.name}' is edit-distance {best_dist} from popular "
        f"'{best_target}'",
    )


# Ordered registry of all scorers, used by the engine.
ALL_SCORERS = (
    score_new_maintainer_spike,
    score_bait_keywords,
    score_readme_deps_mismatch,
    score_typosquat,
)
