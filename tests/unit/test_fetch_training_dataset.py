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


def test_zero_counts_select_nothing(tmp_path):
    entries = [
        {"repo_path": "samples/pypi/malicious_intent/pkg/a.zip", "category": "malicious_intent", "package_name": "pkg", "size_hint": "100"}
    ]
    assert ftd.download_malicious_archives(entries, tmp_path / "m", tmp_path / "m.jsonl", 0, 1, 1024 * 1024, 0.0, 5, dry_run=True) == 0
    assert ftd.download_clean_archives(tmp_path / "c", tmp_path / "c.jsonl", set(), 0, 1024 * 1024, 0.0, dry_run=True) == 0


def test_compromised_share_target_is_enforced(tmp_path):
    entries = [
        {"repo_path": f"samples/pypi/compromised_lib/c{i}/c{i}.zip", "category": "compromised_lib", "package_name": f"c{i}", "size_hint": "100"}
        for i in range(6)
    ] + [
        {"repo_path": f"samples/pypi/malicious_intent/m{i}/m{i}.zip", "category": "malicious_intent", "package_name": f"m{i}", "size_hint": "100"}
        for i in range(10)
    ]
    captured_blobs = []

    def _fake_get(url, timeout=30, github_api=False, max_bytes=None):
        captured_blobs.append(url)
        return b"zipdata"

    with patch.object(ftd, "_http_get_bytes", side_effect=_fake_get):
        n = ftd.download_malicious_archives(
            entries, tmp_path / "m", tmp_path / "m.jsonl",
            count=10, max_per_family=1, max_file_bytes=1024 * 1024,
            delay=0.0, timeout=5, dry_run=False, shuffle=True, seed=1, compromised_share=0.2,
        )
    assert n == 10
    comp_count = sum(1 for u in captured_blobs if "/compromised_lib/" in u)
    assert comp_count == 2


def test_pick_pypi_release_file_sdist_and_host_guard():
    meta = {
        "urls": [
            {"packagetype": "bdist_wheel", "filename": "demo-1.0-py3-none-any.whl", "url": "https://files.pythonhosted.org/demo.whl", "yanked": False},
            {"packagetype": "sdist", "filename": "demo-1.0.tar.gz", "url": "https://evil.example/demo-1.0.tar.gz", "yanked": False},
            {"packagetype": "sdist", "filename": "demo-1.0.tar.gz", "url": "https://files.pythonhosted.org/packages/demo-1.0.tar.gz", "yanked": False},
        ]
    }
    picked = ftd._pick_pypi_release_file(meta, sdist_only=True)
    assert picked is not None
    assert picked["url"] == "https://files.pythonhosted.org/packages/demo-1.0.tar.gz"


def test_detonate_load_done_shas_retries_failures_and_missing_probes(tmp_path):
    import csv
    from scripts import detonate_training_batch as dtb

    csv_path = tmp_path / "features.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=dtb.CSV_COLUMNS)
        writer.writeheader()
        writer.writerow({"sha256": "aaa", "container_rc": "-1", "log_bytes": "0", "probe_mode": "install"})
        writer.writerow({"sha256": "bbb", "container_rc": "124", "log_bytes": "500", "probe_mode": "install"})
        writer.writerow({"sha256": "ccc", "container_rc": "0", "log_bytes": "0", "probe_mode": "sinkhole"})
        writer.writerow({"sha256": "ddd", "container_rc": "0", "log_bytes": "1200", "probe_mode": "install"})
        writer.writerow({"sha256": "eee", "container_rc": "0", "log_bytes": "1200", "probe_mode": "sinkhole"})

    assert dtb._load_done_shas(csv_path, sinkhole=False) == {"ddd", "eee"}
    assert dtb._load_done_shas(csv_path, sinkhole=True) == {"eee"}
    assert dtb._load_done_shas(csv_path, with_import=True) == set()
