"""TraceTree triage: read-only registry metadata heuristics.

The triage layer sits *before* the detonation engine. It scans public
registry metadata (npm, PyPI) with cheap, read-only heuristics and emits a
*ranked* list of candidate packages worth detonating. It never decides
maliciousness and never downloads or executes package code -- that is the
detonation engine's job. Triage only answers "which packages are suspicious
enough to be worth the cost of a sandbox run?".

Public surface:
    PackageMeta  -- normalized, registry-agnostic metadata for one package.
    Candidate    -- a scored package plus the signals that fired.
    Signal       -- one scorer's result (hit, weight, reason).
    score_package / rank_candidates -- the scoring entrypoints (engine.py).
"""

__version__ = "0.1.0"

from triage.models import Candidate, PackageMeta, Signal
from triage.engine import rank_candidates, score_package

__all__ = [
    "Candidate",
    "PackageMeta",
    "Signal",
    "rank_candidates",
    "score_package",
    "__version__",
]
