"""Offline tests for the CLI, using an injected fake RegistryClient."""
from __future__ import annotations

import json

from tests.triage.conftest import FakeResponse, FakeSession
from triage.cli import run
from triage.fetchers import RegistryClient


def _client(routes):
    return RegistryClient(session=FakeSession(routes), cache_dir=None)


def test_cli_ranks_and_writes_json(tmp_path, npm_doc):
    routes = {
        "https://registry.npmjs.org/axois": FakeResponse(200, npm_doc),
        "https://api.npmjs.org/downloads/point/last-week/axois":
            FakeResponse(200, {"downloads": 4200}),
    }
    out = tmp_path / "candidates.json"
    rc = _client(routes)
    code = run(["--registry", "npm", "--packages", "axois",
                "--out", str(out)], client=rc)
    assert code == 0
    payload = json.loads(out.read_text())
    assert payload["registry"] == "npm"
    assert payload["scanned"] == 1
    assert payload["candidates"][0]["name"] == "axois"
    assert payload["candidates"][0]["score"] > 0
    assert payload["errors"] == []


def test_cli_collects_fetch_errors(tmp_path, npm_doc):
    routes = {"https://registry.npmjs.org/axois": FakeResponse(200, npm_doc)}
    out = tmp_path / "c.json"
    rc = _client(routes)
    code = run(["--packages", "axois,ghost-pkg", "--out", str(out)], client=rc)
    assert code == 0
    payload = json.loads(out.read_text())
    assert any("ghost-pkg" in e for e in payload["errors"])
    assert payload["scanned"] == 2


def test_cli_bad_shape_does_not_abort_batch(tmp_path, npm_doc):
    # One package returns a malformed (list) body; the batch must still rank
    # the good one and record the bad one under errors (finding 5088989235).
    routes = {
        "https://registry.npmjs.org/axois": FakeResponse(200, npm_doc),
        "https://api.npmjs.org/downloads/point/last-week/axois":
            FakeResponse(200, {"downloads": 4200}),
        "https://registry.npmjs.org/weird": FakeResponse(200, []),
    }
    out = tmp_path / "c.json"
    rc = _client(routes)
    code = run(["--packages", "weird,axois", "--out", str(out)], client=rc)
    assert code == 0
    payload = json.loads(out.read_text())
    assert payload["candidates"][0]["name"] == "axois"
    assert any("weird" in e for e in payload["errors"])


def test_cli_no_packages_errors():
    assert run(["--registry", "npm", "--packages", ""]) == 2


def test_cli_pypi_flag(tmp_path, pypi_doc):
    routes = {
        "https://pypi.org/pypi/colorpick/json": FakeResponse(200, pypi_doc),
        "https://pypistats.org/api/packages/colorpick/recent":
            FakeResponse(200, {"data": {"last_week": 100}}),
    }
    out = tmp_path / "c.json"
    rc = _client(routes)
    code = run(["--pypi", "--packages", "colorpick", "--out", str(out)],
               client=rc)
    assert code == 0
    payload = json.loads(out.read_text())
    assert payload["registry"] == "pypi"
    cand = payload["candidates"][0]
    assert cand["detonate_cmd"] == "twig analyze colorpick==0.0.1 --type pip"


def test_cli_packages_file(tmp_path, npm_doc):
    routes = {
        "https://registry.npmjs.org/axois": FakeResponse(200, npm_doc),
        "https://api.npmjs.org/downloads/point/last-week/axois":
            FakeResponse(200, {"downloads": 4200}),
    }
    seeds = tmp_path / "seeds.txt"
    seeds.write_text("# comment\naxois\n\n")
    out = tmp_path / "c.json"
    rc = _client(routes)
    code = run(["--packages-file", str(seeds), "--out", str(out)], client=rc)
    assert code == 0
    payload = json.loads(out.read_text())
    assert payload["scanned"] == 1
