"""Unit tests for the four pure scorers + the levenshtein helper."""
from __future__ import annotations

import pytest

from tests.triage.conftest import days_ago
from triage import scorers
from triage.models import REGISTRY_NPM, REGISTRY_PYPI


# --- levenshtein ------------------------------------------------------------

@pytest.mark.parametrize("a,b,d", [
    ("axios", "axios", 0),
    ("axois", "axios", 1),
    ("requsts", "requests", 1),
    ("", "abc", 3),
    ("abc", "", 3),
    ("kitten", "sitting", 3),
])
def test_levenshtein(a, b, d):
    assert scorers.levenshtein(a, b) == d


# --- new_maintainer_spike ---------------------------------------------------

def test_spike_fires_on_new_sparse_high_download(make_meta):
    m = make_meta(first_published=days_ago(5), num_versions=1,
                  downloads_last_week=5000)
    sig = scorers.score_new_maintainer_spike(m)
    assert sig.hit and sig.score == 3.0
    assert "unexplained spike" in sig.reason


def test_spike_silent_when_old(make_meta):
    m = make_meta(first_published=days_ago(400), num_versions=1,
                  downloads_last_week=5000)
    assert not scorers.score_new_maintainer_spike(m).hit


def test_spike_silent_when_low_downloads(make_meta):
    m = make_meta(first_published=days_ago(5), num_versions=1,
                  downloads_last_week=10)
    assert not scorers.score_new_maintainer_spike(m).hit


def test_spike_silent_when_mature_version_history(make_meta):
    m = make_meta(first_published=days_ago(5), num_versions=20,
                  downloads_last_week=5000)
    assert not scorers.score_new_maintainer_spike(m).hit


def test_spike_silent_without_publish_date(make_meta):
    m = make_meta(first_published=None, downloads_last_week=9999)
    sig = scorers.score_new_maintainer_spike(m)
    assert not sig.hit and "no publish date" in sig.reason


# --- bait_keywords ----------------------------------------------------------

def test_bait_fires_with_network_dep(make_meta):
    m = make_meta(description="unlimited free-api, no-key required",
                  dependencies=["axios"])
    sig = scorers.score_bait_keywords(m)
    assert sig.hit and sig.score == 2.5
    assert "axios" in sig.reason


def test_bait_fires_with_executable(make_meta):
    m = make_meta(readme="pro-unlocked premium free", has_executable=True,
                  dependencies=[])
    assert scorers.score_bait_keywords(m).hit


def test_bait_silent_without_capability(make_meta):
    m = make_meta(description="unlimited free-api", dependencies=["left-pad"],
                  has_executable=False)
    assert not scorers.score_bait_keywords(m).hit


def test_bait_silent_without_bait_text(make_meta):
    m = make_meta(description="a normal http client", dependencies=["axios"])
    assert not scorers.score_bait_keywords(m).hit


# --- readme_deps_mismatch ---------------------------------------------------

def test_mismatch_fires_trivial_util_with_networking(make_meta):
    m = make_meta(description="a tiny color picker", dependencies=["requests"])
    sig = scorers.score_readme_deps_mismatch(m)
    assert sig.hit and sig.score == 2.0
    assert "requests" in sig.reason


def test_mismatch_fires_with_exec_dep(make_meta):
    m = make_meta(description="is-odd checker", dependencies=["child_process"])
    assert scorers.score_readme_deps_mismatch(m).hit


def test_mismatch_silent_when_trivial_and_clean(make_meta):
    m = make_meta(description="a tiny color picker", dependencies=[])
    assert not scorers.score_readme_deps_mismatch(m).hit


def test_mismatch_silent_when_not_trivial(make_meta):
    m = make_meta(description="full featured web framework",
                  dependencies=["requests", "child_process"])
    assert not scorers.score_readme_deps_mismatch(m).hit


# --- typosquat --------------------------------------------------------------

def test_typosquat_fires_distance_one_npm(make_meta):
    m = make_meta(name="axois", registry=REGISTRY_NPM)
    sig = scorers.score_typosquat(m)
    assert sig.hit and sig.score == 3.0
    assert "axios" in sig.reason


def test_typosquat_half_weight_distance_two(make_meta):
    # Two independent substitutions (r->x, s->z), not a transposition => OSA 2.
    m = make_meta(name="xequestz", registry=REGISTRY_PYPI)
    sig = scorers.score_typosquat(m)
    assert sig.hit and sig.score == 1.5
    assert "edit-distance 2" in sig.reason


def test_typosquat_silent_on_exact_match(make_meta):
    m = make_meta(name="requests", registry=REGISTRY_PYPI)
    sig = scorers.score_typosquat(m)
    assert not sig.hit and "not a squat" in sig.reason


def test_typosquat_ignores_scope(make_meta):
    # @evil/axios -> bare name 'axios' is an exact match, not a squat.
    m = make_meta(name="@evil/axios", registry=REGISTRY_NPM)
    assert not scorers.score_typosquat(m).hit


def test_typosquat_silent_short_name(make_meta):
    m = make_meta(name="ax", registry=REGISTRY_NPM)
    assert not scorers.score_typosquat(m).hit


def test_typosquat_silent_distinct_name(make_meta):
    m = make_meta(name="my-unique-internal-tool", registry=REGISTRY_NPM)
    assert not scorers.score_typosquat(m).hit


def test_typosquat_pypi_separator_equivalence(make_meta):
    # PEP 503: python_dateutil == python-dateutil, so NOT a typosquat.
    m = make_meta(name="python_dateutil", registry=REGISTRY_PYPI)
    sig = scorers.score_typosquat(m)
    assert not sig.hit and "not a squat" in sig.reason
