"""Regression tests for scripts/fetch_training_dataset.py URL auth validation."""

from unittest.mock import patch

import pytest

from scripts import fetch_training_dataset as ftd


def test_trusted_github_url_accepts_exact_https_hosts():
    assert ftd._is_trusted_github_https_url("https://api.github.com/repos/foo/bar")
    assert ftd._is_trusted_github_https_url("https://raw.githubusercontent.com/foo/bar/main/a.json")
    assert ftd._is_trusted_github_https_url("https://API.GITHUB.COM/repos/foo/bar")


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://evil.example/?next=https://api.github.com/",
        "https://evil.example/raw.githubusercontent.com/file",
        "https://api.github.com.evil.example/repos/foo/bar",
        "https://not-raw.githubusercontent.com/foo/bar",
        "http://api.github.com/repos/foo/bar",
        "file:///etc/passwd",
        "https://api.github.com@evil.example/repos/foo/bar",
    ],
)
def test_trusted_github_url_rejects_spoofed_or_non_https_urls(bad_url):
    assert not ftd._is_trusted_github_https_url(bad_url)


def test_http_get_bytes_does_not_leak_github_token_to_spoofed_url(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "dummy-token-for-test")
    captured = {}

    class _FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, n=-1):
            return b"ok"

    def _fake_urlopen(req, timeout=30):
        captured["headers"] = dict(req.header_items())
        return _FakeResp()

    with patch.object(ftd, "urlopen", side_effect=_fake_urlopen):
        ftd._http_get_bytes("https://evil.example/?x=api.github.com")
    assert "Authorization" not in captured["headers"]
    assert "authorization" not in {k.lower() for k in captured["headers"]}


def test_http_get_bytes_sends_github_token_to_trusted_host(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "dummy-token-for-test")
    captured = {}

    class _FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, n=-1):
            return b"ok"

    def _fake_urlopen(req, timeout=30):
        captured["headers"] = {k.lower(): v for k, v in req.header_items()}
        return _FakeResp()

    with patch.object(ftd, "urlopen", side_effect=_fake_urlopen):
        ftd._http_get_bytes("https://api.github.com/repos/DataDog/malicious-software-packages-dataset")
    assert captured["headers"].get("authorization") == "Bearer dummy-token-for-test"


def test_http_get_bytes_rejects_non_https():
    with pytest.raises(ValueError, match="non-HTTPS"):
        ftd._http_get_bytes("http://api.github.com/repos/foo/bar")
    with pytest.raises(ValueError, match="non-HTTPS"):
        ftd._http_get_bytes("file:///etc/passwd")
