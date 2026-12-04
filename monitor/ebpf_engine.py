"""
SPDX-License-Identifier: Apache-2.0
Copyright (C) 2026 TraceTree Authors

eBPF Userspace Ingestion Engine.

KERNEL LOADER INTERFACE ASSUMPTION:
The kernel loader is written by another session. Assume this interface:
an executable named tracetree-loader that takes the argument --cgroup-id
followed by a decimal 64-bit id, and writes back-to-back fixed-size event
records (each starting with the common header from events.h, whose size
field gives the record length) to stdout.

PROTOCOL V1 RESYNC & INTEGRITY LIMITATIONS (V1 LACKS MAGIC OR CHECKSUM):
TraceTree Event Contract Version 1 defines fixed-size C structures without
a dedicated framing magic number (e.g., 0x54524143 / 'TRAC') or an integrity
checksum (e.g., CRC32 or HMAC). The common header begins directly with:
  - version: __u32 (1) = b"\\x01\\x00\\x00\\x00"
  - event_type: __u16 (1..7)
  - size: __u16 (matches EXPECTED_SIZES[event_type])

GARBAGE ACCEPTANCE VECTORS IN RESYNCHRONIZATION:
Because there is no magic number or checksum, resynchronization can falsely
accept arbitrary binary data as a genuine event under the following scenarios:
1. Adversarial/Collateral Payload Collisions:
   If an event payload (such as arbitrary binary command-line arguments in
   EventExec.argv, raw socket paths in EventConnect.unix_path, or binary data
   in EventPtrace.data) contains the 8-byte byte sequence:
     b"\\x01\\x00\\x00\\x00" + struct.pack("<HH", event_type, expected_size)
   AND the stream is currently desynchronized (e.g. after a dropped byte or
   corrupted length), the resync scanner will mistake this payload offset for
   a valid event header.
2. Accidental False Positives from Unstructured Streams:
   In uniform random noise, the probability of an 8-byte candidate matching
   version=1, a valid event_type in [1..7], and its exact expected size is
   7 / (2^64) ≈ 3.8e-19. However, in non-uniform binary data (e.g. ELF headers,
   compiler artifacts, serialized structures), little-endian integers with
   value 1 followed by small integers are common patterns.
3. Deserialization Consequence:
   Once locked onto a false header, ctypes will unpack the subsequent bytes as
   process metadata (tgid, comm, target paths). Strings are decoded with NUL
   termination and replacement characters, meaning ctypes will NOT raise an
   exception on arbitrary byte patterns. The decoder will emit a phantom event
   with distorted attributes and advance the stream pointer by `size` bytes,
   potentially creating cascading framing desynchronization with downstream
   genuine records until another resync occurs.

Mitigation for Contract V2:
Contract V2 should introduce an 8-byte magic constant (e.g. 0x5452414345545245),
a header checksum (CRC32C), and payload CRC to render false resync impossible.
"""

import os
import selectors
import shutil
import struct
import subprocess
import sys
import threading
import time
import zlib
from typing import Any, BinaryIO, Dict, Iterable, List, Optional, Union

from graph.builder import build_cascade_graph
from monitor.ebpf_schema import (
    TRACETREE_EVENT_CONNECT,
    TRACETREE_EVENT_EXEC,
    TRACETREE_EVENT_EXIT,
    TRACETREE_EVENT_FORK,
    TRACETREE_EVENT_LOST,
    TRACETREE_EVENT_OPENAT,
    TRACETREE_EVENT_PTRACE,
    TRACETREE_EVENT_VERSION,
    EbpfDecodeError,
    EventConnect,
    EventExec,
    EventExit,
    EventFork,
    EventHeader,
    EventLost,
    EventOpenat,
    EventPtrace,
    decode_event,
    map_ebpf_to_parsed_data,
)

HEADER_SIZE = 80
FRAME_MAGIC = 0x54524345
FRAME_MAGIC_BYTES = struct.pack("<I", FRAME_MAGIC)
FRAME_HEADER_SIZE = 12
DEFAULT_MAX_BUFFER_SIZE = 65536  # 64 KiB cap (largest valid record is 856 bytes)

EXPECTED_SIZES = {
    TRACETREE_EVENT_EXEC: 856,
    TRACETREE_EVENT_OPENAT: 360,
    TRACETREE_EVENT_CONNECT: 232,
    TRACETREE_EVENT_PTRACE: 120,
    TRACETREE_EVENT_EXIT: 96,
    TRACETREE_EVENT_FORK: 104,
    TRACETREE_EVENT_LOST: 112,
}

VALID_PAYLOAD_SIZES = frozenset(EXPECTED_SIZES.values())


def encode_framed_event(payload: bytes) -> bytes:
    """Wrap a V1 binary event record in the 12-byte little-endian framing envelope."""
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    return struct.pack("<III", FRAME_MAGIC, len(payload), crc) + payload


class EbpfUnavailable(RuntimeError):
    """Raised when eBPF monitoring is unavailable (e.g. non-Linux, or loader missing)."""
    pass


class EbpfLoaderError(RuntimeError):
    """Raised when the eBPF loader subprocess fails or terminates unexpectedly."""
    pass


class BoundedStderrBuffer:
    """Bounded stderr buffer preserving first 64 KB and last 64 KB to prevent OOM/deadlocks."""

    def __init__(self, head_limit: int = 65536, tail_limit: int = 65536) -> None:
        self.head_limit = head_limit
        self.tail_limit = tail_limit
        self.head = bytearray()
        self.tail = bytearray()
        self.total_bytes = 0
        self._lock = threading.Lock()

    def write(self, data: bytes) -> None:
        if not data:
            return
        with self._lock:
            self.total_bytes += len(data)
            if len(self.head) < self.head_limit:
                needed = self.head_limit - len(self.head)
                self.head.extend(data[:needed])
            self.tail.extend(data)
            if len(self.tail) > self.tail_limit:
                del self.tail[:-self.tail_limit]

    def getvalue_str(self) -> str:
        with self._lock:
            if self.total_bytes <= len(self.head):
                return self.head.decode("utf-8", errors="replace")
            omitted = self.total_bytes - len(self.head) - len(self.tail)
            if omitted > 0:
                return (
                    f"{self.head.decode('utf-8', errors='replace')}\n"
                    f"... [{omitted} bytes omitted] ...\n"
                    f"{self.tail.decode('utf-8', errors='replace')}"
                )
            overlap = len(self.head) + len(self.tail) - self.total_bytes
            if overlap > 0:
                combined = bytes(self.head) + bytes(self.tail[overlap:])
            else:
                combined = bytes(self.head) + bytes(self.tail)
            return combined.decode("utf-8", errors="replace")


class DecodedStream(list):
    """List of decoded eBPF event dictionaries with stream framing diagnostics."""

    def __init__(self, iterable: Optional[Iterable[Dict[str, Any]]] = None) -> None:
        super().__init__(iterable or [])
        self.resync_count: int = 0
        self.corrupt_records_count: int = 0
        self.corrupt_frames: int = 0
        self.bad_version_count: int = 0
        self.bad_size_count: int = 0
        self.bad_magic_count: int = 0
        self.bad_crc_count: int = 0
        self.noise_bytes_skipped: int = 0
        self.discarded_bytes: int = 0
        self.buffer_overflow_count: int = 0
        self.unconsumed_bytes: int = 0
        self.framing_mode: str = "unknown"
        self.errors: List[str] = []


def check_ebpf_availability(
    loader_path: str = "tracetree-loader",
    enforce_platform: bool = True,
) -> None:
    """
    Verify platform and loader availability.
    Raises EbpfUnavailable if not running on Linux or if loader binary is missing.
    """
    if enforce_platform and sys.platform != "linux":
        raise EbpfUnavailable(
            f"eBPF engine is only supported on Linux (running on {sys.platform}). "
            "Suggest using --engine=strace."
        )

    resolved = shutil.which(loader_path) or (
        os.path.isfile(loader_path) and os.access(loader_path, os.X_OK)
    )
    if not resolved:
        raise EbpfUnavailable(
            f"eBPF loader '{loader_path}' not found or not executable. "
            "Suggest using --engine=strace."
        )


def decode_stream(
    chunks: Union[Iterable[bytes], bytes, BinaryIO],
    stats: Optional[Dict[str, Any]] = None,
    max_buffer_size: int = DEFAULT_MAX_BUFFER_SIZE,
    framed: Optional[bool] = None,
) -> DecodedStream:
    """
    Pure function decoding binary stream chunks into framed or raw V1 eBPF event dictionaries.

    Handles:
    - 12-byte little-endian framing envelope (magic=0x54524345, payload_len, IEEE CRC32)
    - Backward-compatible legacy raw V1 stream auto-detection when framed is None
    - Partial reads across header or payload boundaries
    - Back-to-back records within a single chunk
    - Strict resynchronization on FRAME_MAGIC_BYTES in framed mode (never \\x01\\x00\\x00\\x00)
    - Resync from offset 1 on CRC/length/decode failure so truncated frames do not swallow valid frames
    - Hard buffer cap preventing unbounded memory growth on invalid streams
    - Surfaces framing diagnostics and error counts without crashing
    """
    if isinstance(chunks, (bytes, bytearray)):
        chunks_iter: Iterable[bytes] = [bytes(chunks)]
    elif hasattr(chunks, "read"):
        def _read_io() -> Iterable[bytes]:
            while True:
                buf_chunk = chunks.read(4096)
                if not buf_chunk:
                    break
                yield buf_chunk
        chunks_iter = _read_io()
    else:
        chunks_iter = chunks

    buf = bytearray()
    events = DecodedStream()
    resync_count = 0
    corrupt_records_count = 0
    bad_version_count = 0
    bad_size_count = 0
    bad_magic_count = 0
    bad_crc_count = 0
    noise_bytes_skipped = 0
    buffer_overflow_count = 0
    errors: List[str] = []
    eof_corrupt_counted = False
    last_framed_skip_left_trailing = False

    if framed is True:
        mode: Optional[str] = "framed"
    elif framed is False:
        mode = "raw"
    else:
        mode = None

    def _has_framed_candidate(data: bytearray) -> bool:
        idx = data.find(FRAME_MAGIC_BYTES, 1)
        while idx != -1:
            if idx + 8 <= len(data):
                cand_len = struct.unpack_from("<I", data, idx + 4)[0]
                if cand_len in VALID_PAYLOAD_SIZES:
                    return True
            idx = data.find(FRAME_MAGIC_BYTES, idx + 1)
        return False

    def _drain_buffer(is_eof: bool) -> None:
        nonlocal mode, resync_count, corrupt_records_count, bad_version_count
        nonlocal bad_size_count, bad_magic_count, bad_crc_count, noise_bytes_skipped
        nonlocal eof_corrupt_counted, last_framed_skip_left_trailing

        # Auto-detect framing mode when framed=None
        while mode is None:
            if len(buf) < FRAME_HEADER_SIZE:
                if is_eof and len(buf) >= 4:
                    magic_cand = struct.unpack_from("<I", buf, 0)[0]
                    if (
                        buf[:4] == FRAME_MAGIC_BYTES
                        or (magic_cand ^ FRAME_MAGIC).bit_count() == 1
                        or FRAME_MAGIC_BYTES in buf
                    ):
                        mode = "framed"
                break

            if buf[:4] == FRAME_MAGIC_BYTES:
                mode = "framed"
                break

            magic_cand = struct.unpack_from("<I", buf, 0)[0]
            if (magic_cand ^ FRAME_MAGIC).bit_count() == 1:
                mode = "framed"
                break

            version, event_type, size = struct.unpack_from("<IHH", buf, 0)
            expected_size = EXPECTED_SIZES.get(event_type)
            has_valid_raw_hdr = (
                version == TRACETREE_EVENT_VERSION
                and expected_size is not None
                and size == expected_size
            )

            if not has_valid_raw_hdr and FRAME_MAGIC_BYTES in buf:
                mode = "framed"
                break

            if has_valid_raw_hdr and _has_framed_candidate(buf):
                mode = "framed"
                break

            if len(buf) < HEADER_SIZE:
                if not is_eof:
                    break
                next_frame = buf.find(FRAME_MAGIC_BYTES, 1)
                if next_frame != -1:
                    resync_count += 1
                    corrupt_records_count += 1
                    noise_bytes_skipped += next_frame
                    errors.append(
                        f"Auto-detect skipped {next_frame} leading noise bytes before framed record"
                    )
                    del buf[:next_frame]
                    mode = "framed"
                break

            if has_valid_raw_hdr:
                if len(buf) < size:
                    if not is_eof:
                        break
                    next_frame = buf.find(FRAME_MAGIC_BYTES, 1)
                    next_raw = buf.find(b"\x01\x00\x00\x00", 1)
                    if next_frame != -1:
                        resync_count += 1
                        corrupt_records_count += 1
                        bad_size_count += 1
                        noise_bytes_skipped += next_frame
                        errors.append(
                            f"Truncated raw record at EOF; resynced to framed header after {next_frame} bytes"
                        )
                        del buf[:next_frame]
                        mode = "framed"
                        break
                    elif next_raw != -1:
                        resync_count += 1
                        corrupt_records_count += 1
                        bad_size_count += 1
                        noise_bytes_skipped += next_raw
                        errors.append(
                            f"Truncated raw record at EOF; resynced after {next_raw} bytes"
                        )
                        del buf[:next_raw]
                        mode = "raw"
                        break
                    break

                record_bytes = bytes(buf[:size])
                try:
                    event_dict = decode_event(record_bytes)
                    mode = "raw"
                    events.append(event_dict)
                    del buf[:size]
                    break
                except EbpfDecodeError:
                    pass

            # Offset 0 is neither FRAME_MAGIC_BYTES nor a valid raw V1 record
            err_detail = ""
            if version != TRACETREE_EVENT_VERSION:
                bad_version_count += 1
                err_detail = f"Invalid version {version} (expected {TRACETREE_EVENT_VERSION})"
            elif expected_size is None:
                err_detail = f"Unknown event type {event_type}"
            elif size != expected_size:
                bad_size_count += 1
                err_detail = (
                    f"Size mismatch for event type {event_type}: "
                    f"got {size}, expected {expected_size}"
                )
            else:
                err_detail = "Payload decode failed"

            next_frame = buf.find(FRAME_MAGIC_BYTES, 1)
            next_raw = buf.find(b"\x01\x00\x00\x00", 1)
            if next_frame != -1:
                skip = next_frame
            elif next_raw != -1:
                skip = next_raw
            else:
                skip = max(1, len(buf) - 3)

            resync_count += 1
            corrupt_records_count += 1
            noise_bytes_skipped += skip
            errors.append(f"Header framing error: {err_detail}; skipped {skip} bytes")
            del buf[:skip]
            if next_frame != -1:
                mode = "framed"
                break

        if mode == "framed":
            while len(buf) >= FRAME_HEADER_SIZE:
                if buf[:4] != FRAME_MAGIC_BYTES:
                    next_magic = buf.find(FRAME_MAGIC_BYTES, 1)
                    if next_magic == -1 and is_eof:
                        # At EOF with no remaining magic; drain to <=3 bytes for bounded stats consistency
                        if len(buf) > 3:
                            skip = len(buf) - 3
                            bad_magic_count += 1
                            corrupt_records_count += 1
                            resync_count += 1
                            noise_bytes_skipped += skip
                            errors.append(
                                f"Bad frame magic at EOF; skipped {skip} bytes"
                            )
                            del buf[:skip]
                            last_framed_skip_left_trailing = True
                        break
                    skip = next_magic if next_magic != -1 else max(1, len(buf) - 3)
                    bad_magic_count += 1
                    corrupt_records_count += 1
                    resync_count += 1
                    noise_bytes_skipped += skip
                    errors.append(
                        f"Frame magic mismatch; resyncing skipped {skip} bytes"
                    )
                    del buf[:skip]
                    continue

                _, payload_len, expected_crc = struct.unpack_from("<III", buf, 0)
                if payload_len not in VALID_PAYLOAD_SIZES:
                    next_magic = buf.find(FRAME_MAGIC_BYTES, 1)
                    skip = next_magic if next_magic != -1 else max(1, len(buf) - 3)
                    bad_size_count += 1
                    corrupt_records_count += 1
                    resync_count += 1
                    noise_bytes_skipped += skip
                    errors.append(
                        f"Invalid framed payload_len {payload_len}; skipped {skip} bytes"
                    )
                    del buf[:skip]
                    if is_eof and next_magic == -1:
                        last_framed_skip_left_trailing = True
                    continue

                if len(buf) < FRAME_HEADER_SIZE + payload_len:
                    if is_eof:
                        next_magic = buf.find(FRAME_MAGIC_BYTES, 1)
                        if next_magic != -1:
                            bad_size_count += 1
                            corrupt_records_count += 1
                            resync_count += 1
                            noise_bytes_skipped += next_magic
                            errors.append(
                                f"Truncated frame at EOF (expected {payload_len} payload bytes); "
                                f"resynced after {next_magic} bytes"
                            )
                            del buf[:next_magic]
                            continue
                        else:
                            corrupt_records_count += 1
                            bad_size_count += 1
                            eof_corrupt_counted = True
                            errors.append(
                                f"Truncated frame at EOF (expected {payload_len} payload bytes, "
                                f"got {len(buf) - FRAME_HEADER_SIZE})"
                            )
                    break

                payload = bytes(buf[FRAME_HEADER_SIZE : FRAME_HEADER_SIZE + payload_len])
                actual_crc = zlib.crc32(payload) & 0xFFFFFFFF
                if actual_crc != expected_crc:
                    next_magic = buf.find(FRAME_MAGIC_BYTES, 1)
                    skip = next_magic if next_magic != -1 else max(1, len(buf) - 3)
                    bad_crc_count += 1
                    corrupt_records_count += 1
                    resync_count += 1
                    noise_bytes_skipped += skip
                    errors.append(
                        f"Frame CRC32 mismatch (got 0x{actual_crc:08x}, expected 0x{expected_crc:08x}); "
                        f"skipped {skip} bytes"
                    )
                    del buf[:skip]
                    if is_eof and next_magic == -1:
                        last_framed_skip_left_trailing = True
                    continue

                try:
                    event_dict = decode_event(payload)
                except EbpfDecodeError as ex:
                    ex_msg = str(ex).lower()
                    if "version" in ex_msg:
                        bad_version_count += 1
                    elif "size" in ex_msg:
                        bad_size_count += 1
                    next_magic = buf.find(FRAME_MAGIC_BYTES, 1)
                    skip = next_magic if next_magic != -1 else max(1, len(buf) - 3)
                    corrupt_records_count += 1
                    resync_count += 1
                    noise_bytes_skipped += skip
                    errors.append(
                        f"Framed payload decode failed: {ex}; skipped {skip} bytes"
                    )
                    del buf[:skip]
                    if is_eof and next_magic == -1:
                        last_framed_skip_left_trailing = True
                    continue

                last_framed_skip_left_trailing = False
                events.append(event_dict)
                del buf[: FRAME_HEADER_SIZE + payload_len]

        elif mode == "raw":
            while len(buf) >= HEADER_SIZE:
                version, event_type, size = struct.unpack_from("<IHH", buf, 0)
                expected_size = EXPECTED_SIZES.get(event_type)

                is_valid_header = True
                err_detail = ""

                if version != TRACETREE_EVENT_VERSION:
                    is_valid_header = False
                    bad_version_count += 1
                    err_detail = (
                        f"Invalid version {version} (expected {TRACETREE_EVENT_VERSION})"
                    )
                elif expected_size is None:
                    is_valid_header = False
                    err_detail = f"Unknown event type {event_type}"
                elif size != expected_size:
                    is_valid_header = False
                    bad_size_count += 1
                    err_detail = (
                        f"Size mismatch for event type {event_type}: "
                        f"got {size}, expected {expected_size}"
                    )

                if not is_valid_header:
                    next_magic = buf.find(b"\x01\x00\x00\x00", 1)
                    if next_magic == -1:
                        skip = max(1, len(buf) - 3)
                    else:
                        skip = next_magic

                    resync_count += 1
                    corrupt_records_count += 1
                    noise_bytes_skipped += skip
                    errors.append(
                        f"Header framing error: {err_detail}; skipped {skip} bytes"
                    )
                    del buf[:skip]
                    continue

                if len(buf) < size:
                    if is_eof:
                        next_magic = buf.find(b"\x01\x00\x00\x00", 1)
                        if next_magic != -1:
                            resync_count += 1
                            corrupt_records_count += 1
                            bad_size_count += 1
                            noise_bytes_skipped += next_magic
                            errors.append(
                                f"Truncated raw record at EOF; skipped {next_magic} bytes"
                            )
                            del buf[:next_magic]
                            continue
                    break

                record_bytes = bytes(buf[:size])
                try:
                    event_dict = decode_event(record_bytes)
                    events.append(event_dict)
                    del buf[:size]
                except EbpfDecodeError as ex:
                    resync_count += 1
                    corrupt_records_count += 1
                    noise_bytes_skipped += 1
                    errors.append(
                        f"Payload decode failed for event type {event_type}: {ex}; "
                        "skipping 1 byte"
                    )
                    del buf[:1]

    for chunk in chunks_iter:
        if not chunk:
            continue

        # Enforce maximum buffer cap before allocation
        if len(buf) + len(chunk) > max_buffer_size:
            if len(chunk) > max_buffer_size:
                excess_chunk = len(chunk) - max_buffer_size
                chunk = chunk[-max_buffer_size:]
                noise_bytes_skipped += excess_chunk
                buffer_overflow_count += 1
                errors.append(
                    f"Chunk size exceeded max buffer ({max_buffer_size} bytes); "
                    f"dropped {excess_chunk} leading bytes"
                )

            space_needed = (len(buf) + len(chunk)) - max_buffer_size
            if space_needed > 0:
                drop_len = min(space_needed, len(buf))
                del buf[:drop_len]
                noise_bytes_skipped += drop_len
                buffer_overflow_count += 1
                errors.append(
                    f"Buffer cap of {max_buffer_size} bytes reached; "
                    f"dropped {drop_len} un-framable bytes"
                )

        buf.extend(chunk)
        _drain_buffer(is_eof=False)

        # Ensure buffer size remains strictly capped even if incomplete record stalls
        if len(buf) > max_buffer_size:
            overflow = len(buf) - max_buffer_size
            del buf[:overflow]
            noise_bytes_skipped += overflow
            buffer_overflow_count += 1
            errors.append(
                f"Buffer cap exceeded ({max_buffer_size} bytes); dropped {overflow} bytes"
            )

    _drain_buffer(is_eof=True)

    if len(buf) > 0:
        noise_bytes_skipped += len(buf)
        if mode == "framed" and not eof_corrupt_counted and not last_framed_skip_left_trailing:
            corrupt_records_count += 1
        errors.append(
            f"Unconsumed trailing bytes in stream at EOF: {len(buf)} bytes"
        )

    framing_mode = mode or "unknown"

    events.resync_count = resync_count
    events.corrupt_records_count = corrupt_records_count
    events.corrupt_frames = corrupt_records_count
    events.bad_version_count = bad_version_count
    events.bad_size_count = bad_size_count
    events.bad_magic_count = bad_magic_count
    events.bad_crc_count = bad_crc_count
    events.noise_bytes_skipped = noise_bytes_skipped
    events.discarded_bytes = noise_bytes_skipped
    events.buffer_overflow_count = buffer_overflow_count
    events.unconsumed_bytes = len(buf)
    events.framing_mode = framing_mode
    events.errors = errors

    if stats is not None:
        stats["resync_count"] = resync_count
        stats["corrupt_records_count"] = corrupt_records_count
        stats["corrupt_frames"] = corrupt_records_count
        stats["bad_version_count"] = bad_version_count
        stats["bad_size_count"] = bad_size_count
        stats["bad_magic_count"] = bad_magic_count
        stats["bad_crc_count"] = bad_crc_count
        stats["noise_bytes_skipped"] = noise_bytes_skipped
        stats["discarded_bytes"] = noise_bytes_skipped
        stats["buffer_overflow_count"] = buffer_overflow_count
        stats["unconsumed_bytes"] = len(buf)
        stats["framing_mode"] = framing_mode
        stats["errors"] = list(errors)

    return events


class EbpfEngine:
    """
    Userspace eBPF monitoring engine for TraceTree.

    Spawns tracetree-loader subprocess, frames and decodes binary event stream,
    and returns parsed_data / graph structures.
    """

    def __init__(
        self,
        cgroup_id: int,
        loader_path: str = "tracetree-loader",
        timeout: Optional[float] = None,
        check_platform: bool = True,
        max_buffer_size: int = DEFAULT_MAX_BUFFER_SIZE,
        attach_timeout: float = 15.0,
        framed: Optional[bool] = None,
    ) -> None:
        if not isinstance(cgroup_id, int) or cgroup_id < 0:
            raise ValueError(
                f"cgroup_id must be a non-negative integer, got {cgroup_id}"
            )
        self.cgroup_id: int = cgroup_id
        self.loader_path: str = loader_path
        self.timeout: Optional[float] = timeout
        self.check_platform: bool = check_platform
        self.max_buffer_size: int = max_buffer_size
        self.attach_timeout: float = attach_timeout
        self.framed: Optional[bool] = framed

        if check_platform:
            check_ebpf_availability(
                loader_path=self.loader_path,
                enforce_platform=True,
            )

        self.proc: Optional[subprocess.Popen] = None
        self.raw_events: List[Dict[str, Any]] = []
        self.parsed_data: Optional[Dict[str, Any]] = None
        self._stderr_buffer = BoundedStderrBuffer()
        self._attached_event = threading.Event()
        self._stderr_thread: Optional[threading.Thread] = None
        self.stats: Dict[str, Any] = {
            "events_decoded": 0,
            "resync_count": 0,
            "corrupt_records_count": 0,
            "corrupt_frames": 0,
            "bad_version_count": 0,
            "bad_size_count": 0,
            "bad_magic_count": 0,
            "bad_crc_count": 0,
            "noise_bytes_skipped": 0,
            "discarded_bytes": 0,
            "buffer_overflow_count": 0,
            "unconsumed_bytes": 0,
            "framing_mode": "unknown",
            "loader_exit_code": None,
            "loader_stderr": "",
            "timed_out": False,
            "errors": [],
        }

    def _drain_stderr(self) -> None:
        """Background worker continuously reading stderr into bounded buffer and detecting attach line."""
        if self.proc is None or self.proc.stderr is None:
            return

        line_buf = ""
        read_fn = getattr(self.proc.stderr, "read1", self.proc.stderr.read)
        while True:
            try:
                chunk = read_fn(4096)
            except Exception:
                break
            if not chunk:
                break

            self._stderr_buffer.write(chunk)
            if not self._attached_event.is_set():
                decoded = chunk.decode("utf-8", errors="replace")
                line_buf += decoded
                if "\n" in line_buf or "Streaming events to stdout" in line_buf:
                    lines = line_buf.split("\n")
                    line_buf = lines[-1]
                    for l in lines:
                        if "[loader] Attached and monitoring cgroup" in l:
                            self._attached_event.set()
                            break

        if not self._attached_event.is_set():
            if "[loader] Attached and monitoring cgroup" in line_buf:
                self._attached_event.set()

    def start(self, attach_timeout: Optional[float] = None) -> None:
        """
        Start the kernel loader subprocess and wait until the attach confirmation
        line appears on stderr before returning success.
        """
        if self.proc is not None:
            raise RuntimeError("Loader process is already running.")

        cmd = [self.loader_path, "--cgroup-id", str(self.cgroup_id)]
        if self.framed is False:
            cmd.append("--raw")
        try:
            self.proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except FileNotFoundError as err:
            raise EbpfUnavailable(
                f"Failed to start loader '{self.loader_path}': file not found. "
                "Suggest using --engine=strace."
            ) from err
        except PermissionError as err:
            raise EbpfUnavailable(
                f"Failed to start loader '{self.loader_path}': permission denied. "
                "Suggest using --engine=strace."
            ) from err
        except Exception as err:
            raise EbpfLoaderError(f"Failed to spawn loader process: {err}") from err

        # Start continuous stderr drain thread
        self._attached_event.clear()
        self._stderr_thread = threading.Thread(target=self._drain_stderr, daemon=True)
        self._stderr_thread.start()

        effective_attach_timeout = (
            attach_timeout if attach_timeout is not None else self.attach_timeout
        )
        deadline = time.monotonic() + effective_attach_timeout
        attached = False

        while time.monotonic() < deadline:
            if self._attached_event.wait(timeout=0.05):
                attached = True
                break
            if self.proc.poll() is not None:
                break

        if not attached:
            was_alive = (self.proc.poll() is None)
            timed_out = was_alive or (time.monotonic() >= deadline)
            if was_alive:
                try:
                    self.proc.terminate()
                    self.proc.wait(timeout=2.0)
                except Exception:
                    try:
                        self.proc.kill()
                    except Exception:
                        pass
            if self._stderr_thread is not None:
                self._stderr_thread.join(timeout=2.0)

            captured_stderr = self._stderr_buffer.getvalue_str()
            self.stats["loader_stderr"] = captured_stderr
            exit_code = self.proc.poll()
            self.stats["loader_exit_code"] = exit_code

            if timed_out:
                raise EbpfLoaderError(
                    f"eBPF loader timed out after {effective_attach_timeout}s waiting for attach confirmation. "
                    f"Loader stderr: {captured_stderr.strip()}"
                )
            else:
                raise EbpfLoaderError(
                    f"eBPF loader exited prematurely with code {exit_code} before attaching. "
                    f"Loader stderr: {captured_stderr.strip()}"
                )

    def read_stream(self, timeout: Optional[float] = None) -> DecodedStream:
        """Read binary chunks from loader stdout until EOF or timeout."""
        if self.proc is None or self.proc.stdout is None:
            raise RuntimeError("Loader process is not running. Call start() first.")

        effective_timeout = timeout if timeout is not None else self.timeout
        chunks: List[bytes] = []

        has_fileno = hasattr(self.proc.stdout, "fileno")
        try:
            if has_fileno:
                self.proc.stdout.fileno()
        except Exception:
            has_fileno = False

        if effective_timeout is None or not has_fileno:
            while True:
                chunk = self.proc.stdout.read(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        else:
            sel = selectors.DefaultSelector()
            sel.register(self.proc.stdout, selectors.EVENT_READ)
            deadline = time.monotonic() + effective_timeout
            stdout_read = getattr(self.proc.stdout, "read1", self.proc.stdout.read)

            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self.stats["timed_out"] = True
                    break

                ready = sel.select(timeout=max(0.01, remaining))
                if ready:
                    chunk = stdout_read(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
                else:
                    if self.proc.poll() is not None:
                        chunk = self.proc.stdout.read()
                        if chunk:
                            chunks.append(chunk)
                        break
            sel.close()

        stream_stats: Dict[str, Any] = {}
        decoded = decode_stream(
            chunks,
            stats=stream_stats,
            max_buffer_size=self.max_buffer_size,
            framed=self.framed,
        )
        self.raw_events.extend(decoded)
        self.stats.update(stream_stats)
        self.stats["events_decoded"] = len(self.raw_events)
        return decoded

    def consume_stream(
        self,
        stream: Union[Iterable[bytes], bytes, BinaryIO],
    ) -> Dict[str, Any]:
        """
        Directly ingest a byte stream or chunk iterable without running a loader.
        Returns parsed_data.
        """
        stream_stats: Dict[str, Any] = {}
        decoded = decode_stream(
            stream,
            stats=stream_stats,
            max_buffer_size=self.max_buffer_size,
            framed=self.framed,
        )
        self.raw_events.extend(decoded)
        self.stats.update(stream_stats)
        self.stats["events_decoded"] = len(self.raw_events)
        return self.get_parsed_data()

    def stop(self, timeout: float = 3.0) -> int:
        """
        Clean shutdown: sends SIGTERM, waits up to timeout, then SIGKILL.
        Captures stderr and loader exit code.
        """
        if self.proc is None:
            return self.stats.get("loader_exit_code") or 0

        exit_code = 0
        if self.proc.poll() is None:
            try:
                self.proc.terminate()
                try:
                    exit_code = self.proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    exit_code = self.proc.wait(timeout=2.0)
            except ProcessLookupError:
                exit_code = self.proc.poll() or 0
        else:
            exit_code = self.proc.poll()

        self.stats["loader_exit_code"] = exit_code

        # Wait for stderr thread to finish reading EOF
        if self._stderr_thread is not None and self._stderr_thread.is_alive():
            self._stderr_thread.join(timeout=2.0)

        self.stats["loader_stderr"] = self._stderr_buffer.getvalue_str()
        return exit_code

    def get_parsed_data(self) -> Dict[str, Any]:
        """
        Convert decoded events into the TraceTree parsed_data dictionary.
        Surfaces corrupt records, resync steps, and abnormal exit codes in flags.
        """
        parsed = map_ebpf_to_parsed_data(list(self.raw_events))

        c_count = self.stats.get("corrupt_records_count", 0)
        r_count = self.stats.get("resync_count", 0)
        if c_count > 0 or r_count > 0:
            parsed["flags"].append(
                f"eBPF stream framing warning: {c_count} corrupt record(s) "
                f"encountered ({r_count} resync step(s))"
            )

        overflow_count = self.stats.get("buffer_overflow_count", 0)
        if overflow_count > 0:
            parsed["flags"].append(
                f"eBPF stream framing warning: buffer cap hit {overflow_count} time(s); "
                f"{self.stats.get('noise_bytes_skipped', 0)} bytes of noise dropped"
            )

        loader_code = self.stats.get("loader_exit_code")
        if loader_code is not None and loader_code != 0:
            parsed["flags"].append(
                f"eBPF loader process exited with error code {loader_code}"
            )

        unconsumed = self.stats.get("unconsumed_bytes", 0)
        if unconsumed > 0:
            parsed["flags"].append(
                f"eBPF stream warning: {unconsumed} unconsumed trailing byte(s) at EOF"
            )

        if self.stats.get("timed_out", False):
            parsed["flags"].append("eBPF stream ingestion timed out")

        parsed_stats = parsed.setdefault("stats", {})
        parsed_stats.update(self.stats)
        parsed_stats["errors"] = list(self.stats.get("errors", []))

        self.parsed_data = parsed
        return parsed

    def get_graph_data(
        self,
        signature_matches: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Build directed cascade graph from parsed events."""
        parsed = self.get_parsed_data()
        return build_cascade_graph(parsed, signature_matches=signature_matches)

    def run(self, timeout: Optional[float] = None) -> Dict[str, Any]:
        """Execute full monitoring lifecycle: start -> read_stream -> stop."""
        self.start()
        try:
            self.read_stream(timeout=timeout)
        finally:
            self.stop()
        return self.get_parsed_data()

    def __enter__(self) -> "EbpfEngine":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()
