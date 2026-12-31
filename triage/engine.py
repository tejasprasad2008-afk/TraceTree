"""Scoring + ranking: turn normalized metadata into ranked candidates.

This is the deterministic core. It runs every scorer over a
:class:`~triage.models.PackageMeta`, sums the weights of the signals that
fired, and produces a :class:`~triage.models.Candidate`. Ranking is a stable
sort by descending score. No network here -- fetching lives in
:mod:`triage.fetchers`.
"""
from __future__ import annotations

from collections.abc import Iterable, Sequence

from triage.models import Candidate, PackageMeta, Signal
from triage.scorers import ALL_SCORERS


def run_scorers(meta: PackageMeta, scorers=ALL_SCORERS) -> list[Signal]:
    """Run every scorer against ``meta`` and return all Signals (hit or not)."""
    return [scorer(meta) for scorer in scorers]


def score_package(meta: PackageMeta, scorers=ALL_SCORERS) -> Candidate:
    """Score one package into a :class:`Candidate`.

    The candidate score is the sum of the weights of the signals that fired.
    ``signals_hit`` and ``reasons`` capture only the firing signals, so the
    output doubles as an analyst receipt.
    """
    signals = run_scorers(meta, scorers)
    fired = [s for s in signals if s.hit]
    return Candidate(
        name=meta.name,
        registry=meta.registry,
        version=meta.version,
        first_published=meta.first_published,
        downloads_last_week=meta.downloads_last_week,
        signals_hit=[s.name for s in fired],
        score=round(sum(s.score for s in fired), 4),
        reasons=[s.reason for s in fired],
    )


def rank_candidates(
    candidates: Iterable[Candidate], *, include_zero: bool = False
) -> list[Candidate]:
    """Rank candidates highest score first (stable within equal scores).

    By default packages that tripped *no* signal (score 0) are dropped -- they
    are not worth detonating. Pass ``include_zero=True`` to keep them (useful
    for debugging / audit output).
    """
    kept = [c for c in candidates if include_zero or c.score > 0]
    # Python's sort is stable, so ties preserve input order; secondary key on
    # downloads keeps the busier package first among equal scores.
    return sorted(kept, key=lambda c: (c.score, c.downloads_last_week),
                  reverse=True)


def score_and_rank(
    metas: Sequence[PackageMeta], *, include_zero: bool = False
) -> list[Candidate]:
    """Convenience: score a batch of metadata, then rank."""
    return rank_candidates(
        (score_package(m) for m in metas), include_zero=include_zero
    )
