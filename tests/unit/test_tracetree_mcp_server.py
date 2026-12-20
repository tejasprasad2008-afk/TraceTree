"""Exercise the native MCP server's JSON-RPC contract without external scans."""

import json
from unittest.mock import Mock

import pytest

import tracetree_mcp_server as server


def test_initialize_preserves_id_and_advertises_tools():
    response = server.handle_request({"jsonrpc": "2.0", "id": 0, "method": "initialize"})

    assert response["id"] == 0
    assert response["jsonrpc"] == "2.0"
    assert response["result"]["protocolVersion"] == "2024-11-05"
    assert response["result"]["serverInfo"]["name"] == "tracetree-native-mcp"
    assert response["result"]["capabilities"]["tools"]["listChanged"] is False


def test_tools_list_describes_required_arguments():
    response = server.handle_request({"id": "list", "method": "tools/list"})

    assert response["id"] == "list"
    tools = response["result"]["tools"]
    assert len(tools) == 1
    assert tools[0]["name"] == "analyze_strace"
    assert set(tools[0]["inputSchema"]["required"]) == {"log_path", "pkg_path"}


@pytest.mark.parametrize("method", ["unknown", "tools/unknown"])
def test_unknown_method_reports_method_not_found(method):
    response = server.handle_request({"id": 7, "method": method})

    assert response["id"] == 7
    assert response["error"]["code"] == -32601
    assert method in response["error"]["message"]


@pytest.mark.parametrize("arguments", [{}, {"log_path": "trace.log"}, {"pkg_path": "package"}])
def test_missing_arguments_rejected_before_scanning(monkeypatch, arguments):
    parse = Mock()
    monkeypatch.setattr(server, "parse_strace_log", parse)
    response = server.handle_request({
        "id": 8, "method": "tools/call",
        "params": {"name": "analyze_strace", "arguments": arguments},
    })

    assert response["id"] == 8
    assert response["error"]["code"] == -32602
    parse.assert_not_called()


@pytest.mark.parametrize(
    ("signatures", "yara", "verdict"),
    [([], [], "BENIGN"), ([{"name": "signal"}], [], "MALICIOUS"),
     ([], [{"rule": "signal"}], "MALICIOUS")],
)
def test_analyze_strace_returns_results(monkeypatch, signatures, yara, verdict):
    parsed = {"total_severity_score": 12, "flags": ["flag"], "network_destinations": ["host"]}
    parse = Mock(return_value=parsed)
    rules = Mock(return_value=[{"name": "rule"}])
    match = Mock(return_value=signatures)
    scan = Mock(return_value=yara)
    monkeypatch.setattr(server, "parse_strace_log", parse)
    monkeypatch.setattr(server, "load_signatures", rules)
    monkeypatch.setattr(server, "match_signatures", match)
    monkeypatch.setattr(server, "scan_with_yara", scan)
    response = server.handle_request({
        "id": "call", "method": "tools/call",
        "params": {"name": "analyze_strace", "arguments": {
            "log_path": "trace.log", "pkg_path": "package",
        }},
    })

    parse.assert_called_once_with("trace.log")
    match.assert_called_once_with(parsed, rules.return_value)
    scan.assert_called_once_with("trace.log", "package")
    assert response["id"] == "call"
    content = response["result"]["content"]
    assert len(content) == 1 and content[0]["type"] == "text"
    assert json.loads(content[0]["text"]) == {
        "verdict": verdict, "total_severity": 12, "signature_matches": signatures,
        "yara_matches": yara, "flags": ["flag"], "network_destinations": ["host"],
    }


def test_analysis_exception_returns_internal_error(monkeypatch):
    parse = Mock(side_effect=OSError("unreadable trace"))
    scan = Mock()
    monkeypatch.setattr(server, "parse_strace_log", parse)
    monkeypatch.setattr(server, "scan_with_yara", scan)
    response = server.handle_request({
        "id": 9, "method": "tools/call",
        "params": {"name": "analyze_strace", "arguments": {
            "log_path": "trace.log", "pkg_path": "package",
        }},
    })

    assert response["id"] == 9
    assert response["error"] == {"code": -32603, "message": "unreadable trace"}
    scan.assert_not_called()
