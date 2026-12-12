"""Pure-stdlib RFC 4975 MSRP frame codec, chunk reassembler, and RFC 3862 CPIM header parser.

Matches `io.lightrcs.transport.MsrpCodec` and `io.lightrcs.transport.CpimImdnCodec`
byte-for-byte with strict binary safety and hard memory bounds.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field

CRLF = b"\r\n"
DOUBLE_CRLF = b"\r\n\r\n"

MAX_HEADER_SECTION_BYTES = 16 * 1024
MAX_CHUNK_BODY_BYTES = 256 * 1024
MAX_REASSEMBLED_MESSAGE_BYTES = 4 * 1024 * 1024
MAX_HEADER_COUNT = 64
DEFAULT_CHUNK_SIZE = 2048

TX_ID_RE = re.compile(r"^[A-Za-z0-9.+%-]{1,64}$")
METHOD_RE = re.compile(r"^[A-Z]{2,32}$")


@dataclass(frozen=True)
class MsrpByteRange:
    start: int
    end: int  # -1 represents '*'
    total: int  # -1 represents '*'

    def format(self) -> str:
        end_s = "*" if self.end < 0 else str(self.end)
        tot_s = "*" if self.total < 0 else str(self.total)
        return f"{self.start}-{end_s}/{tot_s}"

    @classmethod
    def parse(cls, raw: str) -> MsrpByteRange | None:
        s = raw.strip()
        if "/" not in s:
            return None
        range_part, total_part = s.split("/", 1)
        if "-" not in range_part:
            return None
        start_s, end_s = range_part.split("-", 1)
        try:
            start = int(start_s)
            end = -1 if end_s == "*" else int(end_s)
            total = -1 if total_part == "*" else int(total_part)
        except ValueError:
            return None

        if start < 1:
            return None
        is_zero_len = start == 1 and end == 0 and total in (0, -1)
        if not is_zero_len:
            if end != -1 and end < start:
                return None
            if total != -1 and total < 0:
                return None
            if end != -1 and total != -1 and end > total:
                return None
        return cls(start=start, end=end, total=total)


@dataclass
class MsrpFrame:
    tx_id: str
    method: str | None = None
    status_code: int | None = None
    comment: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    continuation: str = "$"

    def header(self, name: str) -> str | None:
        target = name.lower()
        for k, v in self.headers.items():
            if k.lower() == target:
                return v
        return None


def parse_msrp_frame(buf: bytes) -> tuple[str, MsrpFrame | None, int, str]:
    """Parses one MSRP frame from the start of `buf`.

    Returns `(status, frame, bytes_consumed, error_reason)` where `status` is
    `"ok"`, `"incomplete"`, or `"malformed"`.
    """
    if not buf:
        return ("incomplete", None, 0, "")

    start_line_end = buf.find(CRLF, 0, min(len(buf), 512))
    if start_line_end < 0:
        if len(buf) > 512:
            return ("malformed", None, 0, "MSRP start line exceeds 512 bytes")
        return ("incomplete", None, 0, "")

    start_line = buf[:start_line_end].decode("latin-1")
    if not start_line.startswith("MSRP "):
        return ("malformed", None, 0, "MSRP frame must start with 'MSRP '")
    rest = start_line[5:]
    if " " not in rest:
        return ("malformed", None, 0, f"Malformed start line: {start_line!r}")
    tx_id, tail = rest.split(" ", 1)
    if not TX_ID_RE.fullmatch(tx_id):
        return ("malformed", None, 0, f"Invalid transaction ID: {tx_id!r}")

    first_tok = tail.split(" ", 1)[0]
    method: str | None = None
    status_code: int | None = None
    comment = ""
    if len(first_tok) == 3 and first_tok.isdigit() and 100 <= int(first_tok) <= 699:
        status_code = int(first_tok)
        comment = tail[3:].strip()
    else:
        clean_method = tail.strip()
        if not METHOD_RE.fullmatch(clean_method):
            return ("malformed", None, 0, f"Invalid MSRP method: {clean_method!r}")
        method = clean_method

    headers_start = start_line_end + 2
    end_prefix = f"-------{tx_id}".encode("ascii")
    max_scan = min(len(buf), MAX_HEADER_SECTION_BYTES + MAX_CHUNK_BODY_BYTES + 256)

    marker_idx = -1
    search_from = headers_start
    while search_from < max_scan:
        idx = buf.find(end_prefix, search_from, max_scan)
        if idx < 0:
            break
        flag_idx = idx + len(end_prefix)
        if flag_idx + 2 < len(buf):
            at_line_start = idx == headers_start or (
                idx >= headers_start + 2 and buf[idx - 2 : idx] == CRLF
            )
            flag_byte = buf[flag_idx : flag_idx + 1]
            ends_crlf = buf[flag_idx + 1 : flag_idx + 3] == CRLF
            if at_line_start and flag_byte in (b"$", b"+", b"#") and ends_crlf:
                marker_idx = idx
                break
        search_from = idx + 1

    if marker_idx < 0:
        if len(buf) > MAX_HEADER_SECTION_BYTES + MAX_CHUNK_BODY_BYTES + 256:
            return ("malformed", None, 0, "MSRP frame exceeds maximum bounded size")
        return ("incomplete", None, 0, "")

    cont = chr(buf[marker_idx + len(end_prefix)])
    frame_end = marker_idx + len(end_prefix) + 3

    sep_idx = buf.find(DOUBLE_CRLF, headers_start, marker_idx)
    if sep_idx >= 0:
        header_end = sep_idx
        body_start = sep_idx + 4
        body_end = (
            marker_idx - 2
            if marker_idx >= body_start + 2 and buf[marker_idx - 2 : marker_idx] == CRLF
            else marker_idx
        )
        body_len = body_end - body_start
        if body_len < 0 or body_len > MAX_CHUNK_BODY_BYTES:
            return ("malformed", None, 0, f"MSRP body size out of bounds: {body_len}")
        body = buf[body_start:body_end]
    else:
        header_end = (
            marker_idx - 2
            if marker_idx >= headers_start + 2 and buf[marker_idx - 2 : marker_idx] == CRLF
            else marker_idx
        )
        body = b""

    if header_end - headers_start > MAX_HEADER_SECTION_BYTES:
        return ("malformed", None, 0, "MSRP headers exceed max size")

    headers: dict[str, str] = {}
    if header_end > headers_start:
        lines = buf[headers_start:header_end].decode("latin-1").split("\r\n")
        if len(lines) > MAX_HEADER_COUNT:
            return ("malformed", None, 0, "Too many MSRP headers")
        for line in lines:
            if not line:
                continue
            if ":" not in line:
                return ("malformed", None, 0, f"Malformed header line: {line!r}")
            k, v = line.split(":", 1)
            k = k.strip()
            v = v.strip()
            if not k:
                return ("malformed", None, 0, "Empty MSRP header name")
            headers[k] = v

    if "byte-range" in {k.lower() for k in headers}:
        br_val = next(v for k, v in headers.items() if k.lower() == "byte-range")
        if MsrpByteRange.parse(br_val) is None:
            return ("malformed", None, 0, f"Invalid Byte-Range: {br_val!r}")

    frame = MsrpFrame(
        tx_id=tx_id,
        method=method,
        status_code=status_code,
        comment=comment,
        headers=headers,
        body=body,
        continuation=cont,
    )
    return ("ok", frame, frame_end, "")


def serialize_msrp_response(
    request: MsrpFrame, status_code: int = 200, comment: str = "OK"
) -> bytes:
    lines = [f"MSRP {request.tx_id} {status_code} {comment}"]
    from_path = request.header("From-Path")
    to_path = request.header("To-Path")
    if from_path:
        lines.append(f"To-Path: {from_path}")
    if to_path:
        lines.append(f"From-Path: {to_path}")
    lines.append(f"-------{request.tx_id}$")
    return ("\r\n".join(lines) + "\r\n").encode("latin-1")


def chunk_msrp_send(
    message_id: str,
    to_path: str,
    from_path: str,
    content_type: str,
    payload: bytes,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    extra_headers: dict[str, str] | None = None,
) -> list[bytes]:
    """Serializes `payload` into RFC 4975 MSRP SEND chunks with 1-based Byte-Range."""
    if not payload:
        tx_id = uuid.uuid4().hex[:12]
        hdrs = [
            f"MSRP {tx_id} SEND",
            f"To-Path: {to_path}",
            f"From-Path: {from_path}",
            f"Message-ID: {message_id}",
            "Byte-Range: 1-0/0",
        ]
        for k, v in (extra_headers or {}).items():
            hdrs.append(f"{k}: {v}")
        hdrs.append(f"Content-Type: {content_type}")
        raw = ("\r\n".join(hdrs) + "\r\n\r\n\r\n" + f"-------{tx_id}$\r\n").encode("latin-1")
        return [raw]

    total = len(payload)
    frames: list[bytes] = []
    offset = 0
    while offset < total:
        end_excl = min(offset + chunk_size, total)
        piece = payload[offset:end_excl]
        tx_id = uuid.uuid4().hex[:12]
        flag = "$" if end_excl == total else "+"
        hdrs = [
            f"MSRP {tx_id} SEND",
            f"To-Path: {to_path}",
            f"From-Path: {from_path}",
            f"Message-ID: {message_id}",
            f"Byte-Range: {offset + 1}-{end_excl}/{total}",
        ]
        for k, v in (extra_headers or {}).items():
            hdrs.append(f"{k}: {v}")
        hdrs.append(f"Content-Type: {content_type}")
        head_bytes = ("\r\n".join(hdrs) + "\r\n\r\n").encode("latin-1")
        tail_bytes = f"\r\n-------{tx_id}{flag}\r\n".encode("ascii")
        frames.append(head_bytes + piece + tail_bytes)
        offset = end_excl
    return frames


@dataclass
class _AssemblyState:
    content_type: str
    expected_total: int
    saw_final: bool = False
    chunks: dict[int, bytes] = field(default_factory=dict)
    received_bytes: int = 0
    to_path: str = ""
    from_path: str = ""
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class ReassembledMsrpMessage:
    message_id: str
    content_type: str
    payload: bytes
    to_path: str
    from_path: str
    headers: dict[str, str]


class MsrpChunkReassembler:
    """Out-of-order RFC 4975 multi-chunk reassembler with bounded memory & overlap checks."""

    def __init__(self, max_message_bytes: int = MAX_REASSEMBLED_MESSAGE_BYTES) -> None:
        self.max_message_bytes = max_message_bytes
        self._active: dict[str, _AssemblyState] = {}

    def accept(self, frame: MsrpFrame) -> tuple[str, ReassembledMsrpMessage | None, str]:
        """Returns `(status, completed_msg, reason)` with status in {in_progress, completed, aborted, rejected}."""
        if (frame.method or "").upper() != "SEND":
            return ("rejected", None, "Only MSRP SEND requests are reassembled")

        msg_id = (frame.header("Message-ID") or "").strip()
        if not msg_id:
            return ("rejected", None, "Missing Message-ID")

        if frame.continuation == "#":
            self._active.pop(msg_id, None)
            return ("aborted", None, "Aborted by sender")

        br_raw = frame.header("Byte-Range")
        if not br_raw:
            return ("rejected", None, "Missing Byte-Range")
        br = MsrpByteRange.parse(br_raw)
        if br is None:
            return ("rejected", None, f"Invalid Byte-Range {br_raw!r}")

        ct = (frame.header("Content-Type") or "application/octet-stream").strip()
        to_path = frame.header("To-Path") or ""
        from_path = frame.header("From-Path") or ""

        if br.start == 1 and br.end == 0 and not frame.body and frame.continuation == "$":
            self._active.pop(msg_id, None)
            return (
                "completed",
                ReassembledMsrpMessage(
                    message_id=msg_id,
                    content_type=ct,
                    payload=b"",
                    to_path=to_path,
                    from_path=from_path,
                    headers=dict(frame.headers),
                ),
                "",
            )

        effective_end = br.end if br.end >= 0 else (br.start + len(frame.body) - 1)
        if not frame.body or effective_end < br.start:
            return ("rejected", None, "Empty or invalid MSRP chunk body")
        if len(frame.body) != effective_end - br.start + 1:
            return ("rejected", None, "MSRP chunk body length does not match Byte-Range")
        if effective_end > self.max_message_bytes or br.total > self.max_message_bytes:
            self._active.pop(msg_id, None)
            return ("rejected", None, "MSRP message exceeds size limit")

        state = self._active.get(msg_id)
        if state is None:
            if len(self._active) >= 64:
                self._active.pop(next(iter(self._active)))
            state = _AssemblyState(
                content_type=ct,
                expected_total=br.total,
                to_path=to_path,
                from_path=from_path,
                headers=dict(frame.headers),
            )
            self._active[msg_id] = state

        if br.total >= 0:
            if state.expected_total >= 0 and state.expected_total != br.total:
                self._active.pop(msg_id, None)
                return ("rejected", None, "Conflicting Byte-Range totals")
            state.expected_total = br.total

        if frame.continuation == "$":
            state.saw_final = True
            if state.expected_total < 0:
                state.expected_total = effective_end
            elif effective_end > state.expected_total:
                self._active.pop(msg_id, None)
                return ("rejected", None, "Final chunk exceeds declared total")

        # Overlap / duplicate check
        for existing_start, existing_bytes in state.chunks.items():
            existing_end = existing_start + len(existing_bytes) - 1
            if existing_start == br.start and existing_bytes == frame.body:
                return self._check_complete(msg_id, state)
            if not (effective_end < existing_start or br.start > existing_end):
                self._active.pop(msg_id, None)
                return ("rejected", None, "Overlapping Byte-Range chunk")

        if state.received_bytes + len(frame.body) > self.max_message_bytes:
            self._active.pop(msg_id, None)
            return ("rejected", None, "Accumulated MSRP bytes exceed cap")

        state.chunks[br.start] = frame.body
        state.received_bytes += len(frame.body)
        return self._check_complete(msg_id, state)

    def _check_complete(
        self, msg_id: str, state: _AssemblyState
    ) -> tuple[str, ReassembledMsrpMessage | None, str]:
        total = state.expected_total
        if total < 0 or state.received_bytes != total:
            return ("in_progress", None, "")
        cursor = 1
        out = bytearray()
        for start in sorted(state.chunks.keys()):
            if start != cursor:
                return ("in_progress", None, "")
            chunk = state.chunks[start]
            out.extend(chunk)
            cursor += len(chunk)
        if cursor - 1 != total:
            return ("in_progress", None, "")
        self._active.pop(msg_id, None)
        return (
            "completed",
            ReassembledMsrpMessage(
                message_id=msg_id,
                content_type=state.content_type,
                payload=bytes(out),
                to_path=state.to_path,
                from_path=state.from_path,
                headers=state.headers,
            ),
            "",
        )


@dataclass(frozen=True)
class CpimMetadata:
    sender_uri: str | None
    recipient_uris: list[str]
    message_id: str | None
    inner_content_type: str | None
    date_time: str | None


def extract_cpim_metadata(raw: bytes) -> CpimMetadata | None:
    """Lightweight RFC 3862 CPIM header extractor for Focus routing & mailbox metadata."""
    outer_sep = raw.find(DOUBLE_CRLF)
    if outer_sep <= 0:
        return None
    inner_start = outer_sep + 4
    inner_sep = raw.find(DOUBLE_CRLF, inner_start)
    if inner_sep <= inner_start:
        return None

    sender: str | None = None
    recipients: list[str] = []
    msg_id: str | None = None
    date_time: str | None = None
    inner_ct: str | None = None

    def _extract_addr(val: str) -> str:
        val = val.strip()
        if "<" in val and ">" in val:
            return val[val.index("<") + 1 : val.index(">")].strip()
        return val

    for line in raw[:outer_sep].decode("utf-8", errors="replace").split("\r\n"):
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kl = k.strip().lower()
        v = v.strip()
        if kl == "from":
            sender = _extract_addr(v)
        elif kl == "to":
            recipients.append(_extract_addr(v))
        elif kl == "imdn.message-id":
            msg_id = v
        elif kl == "datetime":
            date_time = v

    for line in raw[inner_start:inner_sep].decode("utf-8", errors="replace").split("\r\n"):
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        if k.strip().lower() == "content-type":
            inner_ct = v.strip()

    return CpimMetadata(
        sender_uri=sender,
        recipient_uris=recipients,
        message_id=msg_id,
        inner_content_type=inner_ct,
        date_time=date_time,
    )
