"""Unit tests for the zero-egress in-container DNS/HTTP/TLS-SNI sinkhole."""

import socket
import struct

from sandbox.sinkhole import (
    build_dns_response,
    parse_dns_query,
    parse_http_preview,
    parse_tls_sni,
)


def _make_dns_query(domain: str, qtype: int = 1, tx_id: bytes = b"\x12\x34") -> bytes:
    header = tx_id + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(lbl)]) + lbl.encode("ascii") for lbl in domain.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


def _make_client_hello(sni: str) -> bytes:
    host_b = sni.encode("ascii")
    sni_list = b"\x00" + struct.pack("!H", len(host_b)) + host_b
    sni_ext_data = struct.pack("!H", len(sni_list)) + sni_list
    ext = struct.pack("!HH", 0x0000, len(sni_ext_data)) + sni_ext_data
    exts = struct.pack("!H", len(ext)) + ext
    body = b"\x03\x03" + (b"\x00" * 32) + b"\x00" + struct.pack("!HH", 2, 0x1301) + b"\x01\x00" + exts
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def test_parse_and_build_dns_a_response():
    q = _make_dns_query("evil-c2.example", qtype=1)
    parsed = parse_dns_query(q)
    assert parsed is not None
    assert parsed[1] == "evil-c2.example"
    assert parsed[2] == 1

    built = build_dns_response(q, "127.0.0.1")
    assert built is not None
    resp, qname, qtype = built
    assert qname == "evil-c2.example"
    assert qtype == 1
    # Last 4 bytes are the sinkhole IPv4 address
    assert socket.inet_ntoa(resp[-4:]) == "127.0.0.1"
    # Answer count == 1
    assert struct.unpack("!H", resp[6:8])[0] == 1


def test_dns_aaaa_returns_empty_noerror():
    q = _make_dns_query("evil-c2.example", qtype=28)
    built = build_dns_response(q, "127.0.0.1")
    assert built is not None
    resp, _qname, qtype = built
    assert qtype == 28
    assert struct.unpack("!H", resp[6:8])[0] == 0


def test_dns_rejects_compression_pointer_in_question():
    malicious = b"\x12\x34" + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
    assert parse_dns_query(malicious) is None


def test_parse_http_preview_extracts_method_path_host():
    raw = b"POST /exfil?id=1 HTTP/1.1\r\nHost: webhook.site\r\nContent-Length: 42\r\n\r\nsecret=abc"
    info = parse_http_preview(raw)
    assert info == {"method": "POST", "path": "/exfil?id=1", "host": "webhook.site"}


def test_parse_tls_sni_extracts_hostname():
    hello = _make_client_hello("api.telegram.org")
    assert parse_tls_sni(hello) == "api.telegram.org"


def test_parse_tls_sni_handles_truncated_bytes():
    assert parse_tls_sni(b"\x16\x03\x01\x00\x05bad") == ""


def test_sandbox_sinkhole_script_injection_runs_after_eth0_down():
    from sandbox.sandbox import _inject_sinkhole_script

    raw = "pip download $TARGET\nip link set eth0 down\nstrace pip install $TARGET\n"
    patched = _inject_sinkhole_script(raw)
    assert patched.index("pip download") < patched.index("ip link set eth0 down")
    assert patched.index("ip link set eth0 down") < patched.index("/tracetree_sinkhole.py")
    assert patched.index("/tracetree_sinkhole.py") < patched.index("strace pip install")
    assert 'kill "$TT_SINKHOLE_PID"' in patched


def test_summarize_sinkhole_events_aggregates_counts_and_domains():
    from sandbox.sandbox import _summarize_sinkhole_events

    raw = (
        b'{"proto":"dns","domain":"webhook.site"}\n'
        b'{"proto":"http","host":"webhook.site","bytes_received":250}\n'
        b'{"proto":"tls","sni":"api.ipify.org","bytes_received":512}\n'
        b'not-json\n'
    )
    summary = _summarize_sinkhole_events(raw)
    assert summary["dns_queries"] == 1
    assert summary["http_hits"] == 1
    assert summary["tls_hits"] == 1
    assert summary["bytes_received"] == 762
    assert summary["domains"] == ["api.ipify.org", "webhook.site"]


def test_behavior_receipt_and_sarif_include_sinkhole_summary(tmp_path):
    import json
    from monitor.sarif import generate_sarif_report
    from orchestrator.ai_mesh import build_behavior_receipt

    strace_log = tmp_path / "pkg_pip_strace.log"
    strace_log.write_text("", encoding="utf-8")
    sh_log = tmp_path / "pkg_pip_strace_sinkhole.jsonl"
    sh_log.write_text(
        '{"proto":"dns","domain":"webhook.site"}\n'
        '{"proto":"http","host":"webhook.site","bytes_received":128}\n',
        encoding="utf-8",
    )

    receipt = build_behavior_receipt(
        target="evil-pkg",
        target_type="pip",
        verdict=(False, 30.0),
        parsed_data={"processes": {}, "events": [], "flags": []},
        graph_data={"stats": {}},
        sig_matches=[],
        temp_patterns=[],
        yara_matches=[],
        log_path=str(strace_log),
    )
    sh = receipt["observed_behavior"]["sinkhole"]
    assert sh["dns_queries"] == 1
    assert sh["http_hits"] == 1
    assert sh["domains"] == ["webhook.site"]

    sarif_str = generate_sarif_report(
        target="evil-pkg",
        parsed_data={"events": []},
        graph_data={"stats": {}},
        sinkhole_summary=sh,
    )
    sarif = json.loads(sarif_str)
    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    results = run["results"]
    rule_ids = [r["ruleId"] for r in results]
    assert "tracetree/sinkhole-network" in rule_ids
    # Every result's ruleIndex must point to the exact matching rule definition
    for res in results:
        idx = res["ruleIndex"]
        assert 0 <= idx < len(rules), f"ruleIndex {idx} out of bounds for {len(rules)} rules"
        assert rules[idx]["id"] == res["ruleId"]


def test_sinkhole_handle_tcp_counts_second_packet_post_body(tmp_path):
    import json, socket, threading, time
    from sandbox.sinkhole import SinkholeServer

    log_file = tmp_path / "sh.jsonl"
    srv = SinkholeServer(log_path=log_file)
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.listen(1)
    port = server_sock.getsockname()[1]

    def _accept():
        conn, _ = server_sock.accept()
        srv._conn_sem.acquire()
        # Pass port=80 semantics for HTTP parsing via direct header check
        srv._handle_tcp(conn, 80)

    t = threading.Thread(target=_accept, daemon=True)
    t.start()

    client = socket.create_connection(("127.0.0.1", port), timeout=2.0)
    hdr = b"POST /exfil HTTP/1.1\r\nHost: evil.test\r\nContent-Length: 16\r\n\r\n"
    body = b"0123456789abcdef"
    client.sendall(hdr)
    time.sleep(0.05)
    client.sendall(body)
    resp = client.recv(1024)
    client.close()
    t.join(timeout=2.0)
    server_sock.close()

    assert b"200 OK" in resp
    rec = json.loads(log_file.read_text(encoding="utf-8").strip())
    assert rec["method"] == "POST"
    assert rec["host"] == "evil.test"
    assert rec["bytes_received"] == len(hdr) + len(body)


def test_sinkhole_handle_tcp_reads_fragmented_long_tls_client_hello(tmp_path):
    """Long ClientHello split at byte 128 must still extract full SNI."""
    import json, socket, threading, time
    from sandbox.sinkhole import SinkholeServer

    long_sni = ("a" * 60) + ".example.test"
    ch = _make_client_hello(long_sni)
    assert len(ch) > 128

    log_file = tmp_path / "sh_tls.jsonl"
    srv = SinkholeServer(log_path=log_file)
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.listen(1)
    port = server_sock.getsockname()[1]

    def _accept():
        conn, _ = server_sock.accept()
        srv._conn_sem.acquire()
        srv._handle_tcp(conn, 443)

    t = threading.Thread(target=_accept, daemon=True)
    t.start()

    client = socket.create_connection(("127.0.0.1", port), timeout=2.0)
    client.sendall(ch[:128])
    time.sleep(0.05)
    client.sendall(ch[128:])
    client.close()
    t.join(timeout=2.0)
    server_sock.close()

    rec = json.loads(log_file.read_text(encoding="utf-8").strip())
    assert rec["proto"] == "tls"
    assert rec["sni"] == long_sni
