"""Shared fixtures for triage tests: offline fakes + metadata builders."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from triage.models import REGISTRY_NPM, PackageMeta


def days_ago(n: float) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=n)


@pytest.fixture
def make_meta():
    """Factory for PackageMeta with sensible defaults; override per test."""
    def _make(**kw) -> PackageMeta:
        base = dict(name="demo-pkg", registry=REGISTRY_NPM, version="1.0.0")
        base.update(kw)
        return PackageMeta(**base)
    return _make


# --- offline HTTP fakes -----------------------------------------------------

class FakeResponse:
    def __init__(self, status_code: int, payload):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class FakeSession:
    """Maps exact URLs to FakeResponse. Unmapped URLs -> 404."""

    def __init__(self, routes: dict):
        self.routes = routes
        self.headers = {}
        self.requested: list[str] = []

    def get(self, url, timeout=None):
        self.requested.append(url)
        if url in self.routes:
            return self.routes[url]
        return FakeResponse(404, {})


@pytest.fixture
def fake_session():
    return lambda routes: FakeSession(routes)


# --- sample raw registry docs ----------------------------------------------

@pytest.fixture
def npm_doc():
    """A registry.npmjs.org-shaped doc for a typosquat of 'axios'."""
    return {
        "name": "axois",
        "description": "free-api unlimited http client, no-key needed",
        "dist-tags": {"latest": "1.0.2"},
        "time": {"created": days_ago(9).isoformat()},
        "versions": {
            "1.0.2": {
                "dependencies": {"node-fetch": "^3.0.0"},
                "bin": {"axois": "cli.js"},
                "keywords": ["http", "free-api"],
            }
        },
        "keywords": ["http", "free-api"],
        "maintainers": [{"name": "newacct"}],
        "readme": "# axois\nfree-api unlimited, no-key, pro-unlocked",
    }


@pytest.fixture
def pypi_doc():
    """A pypi.org/pypi/<pkg>/json-shaped doc, trivial-util + networking."""
    return {
        "info": {
            "name": "colorpick",
            "version": "0.0.1",
            "summary": "a simple color picker utility",
            "keywords": "color, picker, colour",
            "requires_dist": ["requests (>=2.0)", "click ; extra == 'dev'"],
            "author": "someone",
            "description": "# colorpick\nA tiny color picker. Pick a color.",
        },
        "releases": {
            "0.0.1": [
                {"upload_time_iso_8601": days_ago(3).isoformat()}
            ]
        },
    }
