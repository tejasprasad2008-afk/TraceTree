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
