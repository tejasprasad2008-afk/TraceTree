import os
import pytest
import sys
import asyncio
import importlib
import api.main


@pytest.fixture(autouse=True)
def _restore_api_main_state(monkeypatch):
    yield
    monkeypatch.undo()
    importlib.reload(api.main)


def test_api_keys_loading(monkeypatch):
    monkeypatch.setenv("TRACETREE_API_KEYS", "key1, key2 ,  ")
    importlib.reload(api.main)
    assert api.main.VALID_API_KEYS == {"key1", "key2"}

def test_api_keys_missing(monkeypatch):
    monkeypatch.delenv("TRACETREE_API_KEYS", raising=False)
    monkeypatch.setenv("TRACETREE_BIND_HOST", "0.0.0.0")

    with pytest.raises(RuntimeError, match="TRACETREE_API_KEYS is not set"):
        importlib.reload(api.main)

def test_verify_api_key_valid(monkeypatch):
    monkeypatch.setenv("TRACETREE_API_KEYS", "secret_key")
    importlib.reload(api.main)

    result = asyncio.run(api.main.verify_api_key("secret_key"))
    assert result == "secret_key"

def test_verify_api_key_invalid(monkeypatch):
    monkeypatch.setenv("TRACETREE_API_KEYS", "secret_key")
    importlib.reload(api.main)

    with pytest.raises(api.main.HTTPException) as excinfo:
        asyncio.run(api.main.verify_api_key("wrong_key"))
    assert excinfo.value.status_code == 401
    assert excinfo.value.detail == "Invalid API key"


def test_t1_update_env_file_blocks_newline_injection_and_sets_0600(tmp_path):
    env_file = tmp_path / ".env"
    with pytest.raises(api.main.HTTPException) as excinfo:
        api.main._update_env_file(env_file, {"OLLAMA_MODEL": "llama3\nTRACETREE_API_KEYS=evil"})
    assert excinfo.value.status_code == 400
    assert not env_file.exists()

    api.main._update_env_file(env_file, {"OLLAMA_MODEL": "llama3"})
    assert (env_file.stat().st_mode & 0o777) == 0o600
    assert env_file.read_text(encoding="utf-8") == "OLLAMA_MODEL=llama3\n"


def test_t2_update_signatures_fails_closed_without_yara_and_caps_size(monkeypatch):
    import builtins

    real_import = builtins.__import__

    def _no_yara(name, *args, **kwargs):
        if name == "yara":
            raise ImportError("no yara")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _no_yara)
    req = api.main.SignaturesUpdate(rules="rule x { condition: true }")
    with pytest.raises(api.main.HTTPException) as excinfo:
        asyncio.run(api.main.update_signatures(req, api_key="dev-key"))
    assert excinfo.value.status_code == 503

    huge = api.main.SignaturesUpdate(rules="a" * (api.main._MAX_YARA_BYTES + 1))
    with pytest.raises(api.main.HTTPException) as exc_big:
        asyncio.run(api.main.update_signatures(huge, api_key="dev-key"))
    assert exc_big.value.status_code == 413


def test_t3_execute_blocks_host_mutating_subcommands():
    for forbidden in ("train", "dashboard", "install-hook", "uninstall-hook"):
        assert forbidden not in api.main._ALLOWED_SUBCOMMANDS
        req = api.main.CommandRequest(command=f"twig {forbidden}")
        with pytest.raises(api.main.HTTPException) as excinfo:
            asyncio.run(api.main.execute_command(req, api_key="dev-key"))
        assert excinfo.value.status_code == 400


def test_t4_ensure_ollama_model_blocks_non_ollama_loopback_port(monkeypatch):
    # Pin the allowlist so the rejection branch is deterministic regardless of
    # any TRACETREE_ALLOWED_OLLAMA_PORTS set in the host environment.
    monkeypatch.setenv("TRACETREE_ALLOWED_OLLAMA_PORTS", "11434")
    with pytest.raises(api.main.HTTPException) as excinfo:
        api.main._ensure_ollama_model("http://127.0.0.1:6379", "llama3")
    assert excinfo.value.status_code == 400
    assert "not allowed" in excinfo.value.detail

    with pytest.raises(api.main.HTTPException) as exc_meta:
        api.main._ensure_ollama_model("http://169.254.169.254:11434", "llama3")
    assert exc_meta.value.status_code == 400


def test_t8_scan_file_rejects_repo_root_dotenv():
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(api.main.__file__)))
    req = api.main.FileScanRequest(path=os.path.join(project_root, ".env"))
    with pytest.raises(api.main.HTTPException) as excinfo:
        asyncio.run(api.main.scan_file(req, background_tasks=None, api_key="dev-key"))
    assert excinfo.value.status_code == 400
    assert "quarantine" in excinfo.value.detail.lower()
