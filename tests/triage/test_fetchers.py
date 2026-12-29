"""Offline tests for the fetchers: normalization + mocked HTTP + cache."""
from __future__ import annotations

import os
import stat

import pytest

from tests.triage.conftest import FakeResponse, FakeSession
from triage import fetchers
from triage.fetchers import (
    FetchError,
    RegistryClient,
    fetch_meta,
    normalize_npm,
    normalize_pypi,
)


def _client(routes, **kw):
    return RegistryClient(session=FakeSession(routes), cache_dir=None, **kw)


# --- normalization ----------------------------------------------------------

def test_normalize_npm(npm_doc):
    m = normalize_npm(npm_doc, downloads=4200)
    assert m.name == "axois"
    assert m.registry == "npm"
    assert m.version == "1.0.2"
    assert m.dependencies == ["node-fetch"]
    assert m.has_executable is True
    assert m.num_versions == 1
    assert m.downloads_last_week == 4200
    assert m.first_published is not None
    assert m.maintainers == ["newacct"]


def test_normalize_pypi(pypi_doc):
    m = normalize_pypi(pypi_doc, downloads=100)
    assert m.name == "colorpick"
    assert m.registry == "pypi"
    # requires_dist names extracted; versions stripped and extra-gated
    # optional deps (``click ; extra == 'dev'``) excluded as non-runtime.
    assert m.dependencies == ["requests"]
    assert m.num_versions == 1
    assert m.first_published is not None
    # keywords parsed from comma string
    assert "picker" in m.keywords


# --- HTTP path (mocked) -----------------------------------------------------

def test_fetch_npm_combines_registry_and_downloads(npm_doc):
    routes = {
        "https://registry.npmjs.org/axois": FakeResponse(200, npm_doc),
        "https://api.npmjs.org/downloads/point/last-week/axois":
            FakeResponse(200, {"downloads": 4200}),
    }
    client = _client(routes)
    m = fetch_meta("axois", "npm", client)
    assert m.downloads_last_week == 4200
    assert m.dependencies == ["node-fetch"]


def test_fetch_npm_tolerates_missing_downloads(npm_doc):
    routes = {"https://registry.npmjs.org/axois": FakeResponse(200, npm_doc)}
    client = _client(routes)  # downloads endpoint -> 404 -> 0
    m = fetch_meta("axois", "npm", client)
    assert m.downloads_last_week == 0


def test_fetch_pypi(pypi_doc):
    routes = {
        "https://pypi.org/pypi/colorpick/json": FakeResponse(200, pypi_doc),
        "https://pypistats.org/api/packages/colorpick/recent":
            FakeResponse(200, {"data": {"last_week": 100}}),
    }
    client = _client(routes)
    m = fetch_meta("colorpick", "pypi", client)
    assert m.downloads_last_week == 100
    assert m.registry == "pypi"


def test_fetch_404_raises():
    client = _client({})
    with pytest.raises(FetchError):
        fetch_meta("does-not-exist", "npm", client)


def test_unknown_registry_raises(npm_doc):
    client = _client({})
    with pytest.raises(FetchError):
        fetch_meta("x", "cargo", client)


def test_non_200_raises():
    routes = {"https://registry.npmjs.org/boom": FakeResponse(500, {})}
    client = _client(routes)
    with pytest.raises(FetchError):
        fetch_meta("boom", "npm", client)


def test_generic_user_agent_no_personal_data():
    # Real session gets a generic UA; no email/name/project.
    rc = RegistryClient(cache_dir=None)
    ua = rc.session.headers["User-Agent"]
    assert "tracetree-triage" in ua
    for leak in ("@", "gmail", "tejas"):
        assert leak not in ua.lower()


# --- cache ------------------------------------------------------------------

# --- bad-shape responses (finding 5088989235) ------------------------------

@pytest.mark.parametrize("bad", [[], "nope", 42, None])
def test_normalize_npm_rejects_non_dict(bad):
    with pytest.raises(FetchError):
        normalize_npm(bad)


@pytest.mark.parametrize("bad", [[], "nope", {"info": []}, {}])
def test_normalize_pypi_rejects_bad_shape(bad):
    with pytest.raises(FetchError):
        normalize_pypi(bad)


def test_bad_shape_surfaces_as_fetcherror_not_attributeerror(npm_doc):
    # A list response must raise FetchError (which the CLI catches), never an
    # AttributeError that would abort the whole batch.
    routes = {"https://registry.npmjs.org/weird": FakeResponse(200, [])}
    client = _client(routes)
    with pytest.raises(FetchError):
        fetch_meta("weird", "npm", client)


# --- cache hardening (finding 5088989220) -----------------------------------

def test_cache_dir_is_private_and_owned(tmp_path):
    target = tmp_path / "cache"
    rc = RegistryClient(cache_dir=target)
    assert rc.cache_dir is not None
    mode = stat.S_IMODE(os.lstat(rc.cache_dir).st_mode)
    assert mode & 0o077 == 0  # no group/other access


def test_cache_disabled_when_dir_world_accessible(tmp_path):
    # Simulate a pre-created, loosened dir owned by us but mode 0777 that we
    # (test) force to stay loose by making chmod a no-op is hard; instead point
    # at a symlink, which must be rejected outright.
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    rc = RegistryClient(cache_dir=link)
    assert rc.cache_dir is None  # symlinked cache dir refused


def test_cache_write_rejects_symlink_target(tmp_path, npm_doc):
    routes = {"https://registry.npmjs.org/axois": FakeResponse(200, npm_doc)}
    session = FakeSession(routes)
    rc = RegistryClient(session=session, cache_dir=tmp_path / "c")
    assert rc.cache_dir is not None
    url = "https://registry.npmjs.org/axois"
    cache_file = rc._cache_path(url)
    # Plant a symlink where the cache file would go, pointing at a victim.
    victim = tmp_path / "victim.txt"
    victim.write_text("precious")
    cache_file.symlink_to(victim)
    rc._write_cache(url, {"x": 1})
    # os.replace removed the symlink and wrote a real file; victim untouched.
    assert victim.read_text() == "precious"
    assert not cache_file.is_symlink()


def test_cache_round_trip(tmp_path, npm_doc):
    routes = {"https://registry.npmjs.org/axois": FakeResponse(200, npm_doc)}
    session = FakeSession(routes)
    rc = RegistryClient(session=session, cache_dir=tmp_path)
    rc.get_json("https://registry.npmjs.org/axois")
    # Second call served from cache -> no new network request.
    before = len(session.requested)
    rc.get_json("https://registry.npmjs.org/axois")
    assert len(session.requested) == before
