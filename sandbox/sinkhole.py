#!/usr/bin/env python3
"""
SPDX-License-Identifier: Apache-2.0
Zero-egress, pure-stdlib in-container DNS/HTTP/TLS-SNI sinkhole.

Intended to run strictly inside a `--network none` Docker container as a
background process started BEFORE `strace` attaches to the target workload.
It NEVER forwards traffic anywhere — it answers DNS queries with 127.0.0.1,
responds `200 OK` on port 80, records TLS ClientHello SNI on port 443, and
writes bounded JSONL telemetry to `/out/sinkhole_events.jsonl`.
"""

import json
import os
import signal
import socket
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

SINKHOLE_IP = "127.0.0.1"
MAX_DNS_PACKET = 4096
MAX_HTTP_READ = 65536
MAX_EVENTS = 500
MAX_DOMAIN_LEN = 253


def parse_dns_query(packet: bytes) -> Optional[Tuple[bytes, str, int, int, int]]:
    """
    Parse a minimal DNS query packet.
    Returns (tx_id, qname, qtype, qclass, question_end_offset) or None.
    """
    if len(packet) < 17:
        return None
    tx_id = packet[:2]
    flags = struct.unpack("!H", packet[2:4])[0]
    qdcount = struct.unpack("!H", packet[4:6])[0]
    if (flags & 0x8000) != 0 or qdcount < 1:
        return None

    labels: List[str] = []
    idx = 12
    steps = 0
    while idx < len(packet) and steps < 64:
        steps += 1
        length = packet[idx]
        if length == 0:
            idx += 1
            break
        # Reject compression pointers inside question section (prevents loops)
        if (length & 0xC0) != 0 or length > 63:
            return None
        idx += 1
        if idx + length > len(packet):
            return None
        labels.append(packet[idx : idx + length].decode("ascii", errors="replace"))
        idx += length
    else:
        return None

    if idx + 4 > len(packet) or not labels:
        return None
    qname = ".".join(labels)[:MAX_DOMAIN_LEN]
    qtype, qclass = struct.unpack("!HH", packet[idx : idx + 4])
    return tx_id, qname, qtype, qclass, idx + 4


def build_dns_response(packet: bytes, sinkhole_ip: str = SINKHOLE_IP) -> Optional[Tuple[bytes, str, int]]:
    """
    Build a DNS NOERROR response pointing A queries to `sinkhole_ip` and
    returning empty answers for other qtypes (keeps clients moving offline).
    """
    parsed = parse_dns_query(packet)
    if parsed is None:
        return None
    tx_id, qname, qtype, qclass, q_end = parsed
    question = packet[12:q_end]
    # QR=1, AA=1, RD=1, RA=1, RCODE=0
    resp_flags = 0x8580
    if qtype == 1 and qclass == 1:
        header = tx_id + struct.pack("!HHHHH", resp_flags, 1, 1, 0, 0)
        answer = (
            b"\xc0\x0c"
            + struct.pack("!HHIH", 1, 1, 60, 4)
            + socket.inet_aton(sinkhole_ip)
        )
        return header + question + answer, qname, qtype
    # Empty NOERROR for AAAA / TXT / etc. so resolver falls back to A cleanly
    header = tx_id + struct.pack("!HHHHH", resp_flags, 1, 0, 0, 0)
    return header + question, qname, qtype


def parse_tls_sni(data: bytes) -> str:
    """Best-effort extraction of Server Name Indication (SNI) from TLS ClientHello."""
    try:
        if len(data) < 43 or data[0] != 0x16 or data[5] != 0x01:
            return ""
        idx = 43  # TLS record header (5) + handshake header (4) + ver (2) + random (32)
        if idx >= len(data):
            return ""
        sid_len = data[idx]
        idx += 1 + sid_len
        if idx + 2 > len(data):
            return ""
        cs_len = struct.unpack("!H", data[idx : idx + 2])[0]
        idx += 2 + cs_len
        if idx + 1 > len(data):
            return ""
        comp_len = data[idx]
        idx += 1 + comp_len
        if idx + 2 > len(data):
            return ""
        ext_end = min(len(data), idx + 2 + struct.unpack("!H", data[idx : idx + 2])[0])
        idx += 2
        while idx + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", data[idx : idx + 4])
            idx += 4
            if idx + ext_len > ext_end:
                break
            if ext_type == 0x0000 and ext_len >= 5:
                name_len = struct.unpack("!H", data[idx + 3 : idx + 5])[0]
                if idx + 5 + name_len <= ext_end:
                    return data[idx + 5 : idx + 5 + name_len].decode("ascii", errors="replace")[:MAX_DOMAIN_LEN]
            idx += ext_len
    except (struct.error, IndexError, ValueError):
        return ""
    return ""


def parse_http_preview(data: bytes) -> Dict[str, str]:
    """Extract safe HTTP method, path, and Host header without storing raw payload secrets."""
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="replace")
    lines = head.splitlines()
    method, path, host = "", "", ""
    if lines:
        parts = lines[0].split(" ", 2)
        if len(parts) >= 2:
            method = parts[0][:16]
            path = parts[1][:200]
    for line in lines[1:32]:
        if line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip()[:MAX_DOMAIN_LEN]
            break
    return {"method": method, "path": path, "host": host}


class SinkholeServer:
    def __init__(self, log_path: Path, bind_ip: str = SINKHOLE_IP) -> None:
        self.log_path = log_path
        self.bind_ip = bind_ip
        self.stop_event = threading.Event()
        self._lock = threading.Lock()
        self._count = 0
        self._sockets: List[socket.socket] = []

    def _record(self, event: Dict) -> None:
        with self._lock:
            if self._count >= MAX_EVENTS:
                return
            self._count += 1
            event["ts"] = round(time.time(), 3)
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(event) + "\n")

    def _serve_dns(self, port: int = 53) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.bind_ip, port))
        sock.settimeout(0.5)
        self._sockets.append(sock)
        while not self.stop_event.is_set():
            try:
                data, addr = sock.recvfrom(MAX_DNS_PACKET)
            except socket.timeout:
                continue
            except OSError:
                break
            built = build_dns_response(data, self.bind_ip)
            if built is None:
                continue
            resp, qname, qtype = built
            self._record({"proto": "dns", "port": port, "domain": qname, "qtype": qtype})
            try:
                sock.sendto(resp, addr)
            except OSError:
                continue

    def _handle_tcp(self, conn: socket.socket, port: int) -> None:
        try:
            conn.settimeout(1.5)
            chunks: List[bytes] = []
            total = 0
            while total < MAX_HTTP_READ:
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if port == 80 and b"\r\n\r\n" in b"".join(chunks):
                    break
                if port == 443 and total >= 128:
                    break
            data = b"".join(chunks)
            if port == 443:
                sni = parse_tls_sni(data)
                self._record({"proto": "tls", "port": port, "sni": sni, "bytes_received": total})
            else:
                info = parse_http_preview(data)
                self._record({
                    "proto": "http",
                    "port": port,
                    "host": info["host"],
                    "method": info["method"],
                    "path": info["path"],
                    "bytes_received": total,
                })
                try:
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                except OSError:
                    pass
        finally:
            conn.close()

    def _serve_tcp(self, port: int) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.bind_ip, port))
        sock.listen(16)
        sock.settimeout(0.5)
        self._sockets.append(sock)
        while not self.stop_event.is_set():
            try:
                conn, _addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_tcp, args=(conn, port), daemon=True).start()

    def run_forever(self) -> None:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        threads = [
            threading.Thread(target=self._serve_dns, args=(53,), daemon=True),
            threading.Thread(target=self._serve_tcp, args=(80,), daemon=True),
            threading.Thread(target=self._serve_tcp, args=(443,), daemon=True),
        ]
        for t in threads:
            t.start()
        ready = os.environ.get("TT_SINKHOLE_READY", "")
        if ready:
            Path(ready).write_text("ready\n", encoding="utf-8")
        while not self.stop_event.is_set():
            time.sleep(0.1)
        for sock in self._sockets:
            try:
                sock.close()
            except OSError:
                pass


def main() -> int:
    log_path = Path(os.environ.get("TT_SINKHOLE_LOG", "/out/sinkhole_events.jsonl"))
    srv = SinkholeServer(log_path=log_path)

    def _stop(_signum, _frame):
        srv.stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    srv.run_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
