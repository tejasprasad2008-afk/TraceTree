"""Unit tests for scoring + ranking."""
from __future__ import annotations

from tests.triage.conftest import days_ago
from triage.engine import rank_candidates, score_and_rank, score_package
from triage.models import REGISTRY_NPM


def test_score_package_sums_fired_weights(make_meta):
    # Trips typosquat (dist 1 => 3.0) + new_maintainer_spike (3.0) = 6.0
    m = make_meta(name="axois", registry=REGISTRY_NPM,
                  first_published=days_ago(5), num_versions=1,
                  downloads_last_week=4000)
    cand = score_package(m)
    assert cand.score == 6.0
    assert set(cand.signals_hit) == {"typosquat", "new_maintainer_spike"}
    assert len(cand.reasons) == 2


def test_clean_package_scores_zero(make_meta):
    m = make_meta(name="my-unique-tool", first_published=days_ago(500),
                  num_versions=12, downloads_last_week=3,
                  description="a well documented internal tool")
    assert score_package(m).score == 0.0


def test_ranking_drops_zero_by_default(make_meta):
    hot = score_package(make_meta(name="axois", first_published=days_ago(3),
                                  num_versions=1, downloads_last_week=9000))
    cold = score_package(make_meta(name="totally-unique-xyz",
                                   first_published=days_ago(900),
                                   num_versions=30, downloads_last_week=1))
    ranked = rank_candidates([cold, hot])
    assert [c.name for c in ranked] == ["axois"]


def test_ranking_orders_desc_and_keeps_zero_when_asked(make_meta):
    hot = score_package(make_meta(name="axois", first_published=days_ago(3),
                                  num_versions=1, downloads_last_week=9000))
    cold = score_package(make_meta(name="totally-unique-xyz",
                                   first_published=days_ago(900),
                                   num_versions=30, downloads_last_week=1))
    ranked = rank_candidates([cold, hot], include_zero=True)
    assert [c.name for c in ranked] == ["axois", "totally-unique-xyz"]
    assert ranked[0].score > ranked[1].score


def test_tie_break_by_downloads(make_meta):
    # Two typosquats, same score; higher downloads ranks first.
    a = score_package(make_meta(name="axois", downloads_last_week=10,
                                first_published=days_ago(900), num_versions=9))
    b = score_package(make_meta(name="lodosh", downloads_last_week=5000,
                                first_published=days_ago(900), num_versions=9))
    ranked = rank_candidates([a, b])
    assert ranked[0].name == "lodosh"


def test_candidate_to_dict_handoff_shape(make_meta):
    m = make_meta(name="axois", first_published=days_ago(3), num_versions=1,
                  downloads_last_week=9000)
    d = score_package(m).to_dict()
    assert d["name"] == "axois"
    assert d["registry"] == "npm"
    assert d["detonate_type"] == "npm"
    # version-pinned target (finding 5088989250)
    assert d["detonate_cmd"] == "twig analyze axois@1.0.0 --type npm"
    assert isinstance(d["first_published"], str)


def test_pypi_detonate_type_maps_to_pip(make_meta):
    from triage.models import REGISTRY_PYPI
    m = make_meta(name="reqeusts", registry=REGISTRY_PYPI,
                  first_published=days_ago(900), num_versions=9)
    d = score_package(m).to_dict()
    assert d["detonate_type"] == "pip"
    assert d["detonate_cmd"] == "twig analyze reqeusts==1.0.0 --type pip"


def test_detonate_cmd_unversioned_falls_back_to_bare_name(make_meta):
    m = make_meta(name="axois", version="", first_published=days_ago(900),
                  num_versions=9)
    assert score_package(m).detonate_cmd == "twig analyze axois --type npm"


def test_detonate_cmd_shell_safe_for_bang_version(make_meta):
    # PEP 440 epoch versions contain '!', which interactive Bash would treat
    # as history expansion (finding 5090647290). The command must be quoted
    # so it is safe to paste, while version pinning is preserved.
    import shlex
    from triage.models import REGISTRY_PYPI
    m = make_meta(name="example-package", version="1!2.0",
                  registry=REGISTRY_PYPI, first_published=days_ago(900),
                  num_versions=9)
    cand = score_package(m)
    # target still version-pinned
    assert cand.detonate_target == "example-package==1!2.0"
    # '!' forces quoting of that token
    assert "'example-package==1!2.0'" in cand.detonate_cmd
    # and the command round-trips back to the exact argv
    assert shlex.split(cand.detonate_cmd) == [
        "twig", "analyze", "example-package==1!2.0", "--type", "pip"
    ]


def test_score_and_rank_batch(make_meta):
    metas = [
        make_meta(name="axois", first_published=days_ago(3), num_versions=1,
                  downloads_last_week=9000),
        make_meta(name="safe-pkg", first_published=days_ago(900),
                  num_versions=20, downloads_last_week=5),
    ]
    ranked = score_and_rank(metas)
    assert [c.name for c in ranked] == ["axois"]
