"""Pure-stdlib codec & verifier for the LightRCS 32-char ASCII Base64url push tickle.

Matches `io.lightrcs.push.PushTickleCodec` (Spec §2.5) byte-for-byte:
  24-byte raw frame:
    version(1B = 0x01) || flags(1B) || timestampSec(6B BE) || hmacSha256Trunc16B
  Wire representation:
    RFC 4648 §5 unpadded Base64url -> strictly 32 pure-ASCII chars `[A-Za-z0-9_-]{32}`
    (immune to EmulatorHttpServer.kt:226 `receiveText()` UTF-8 U+FFFD corruption).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import time
from dataclasses import dataclass

PROTOCOL_VERSION = 0x01
RAW_FRAME_BYTES = 24
HEADER_BYTES = 8
MAC_TRUNC_BYTES = 16
WIRE_BASE64URL_LENGTH = 32
MIN_SECRET_BYTES = 16
DEFAULT_REPLAY_WINDOW_SEC = 300
MAX_UINT48_TIMESTAMP = 0x0000_FFFF_FFFF_FFFF

FLAG_PAGER_PENDING = 0x01
FLAG_MSRP_PENDING = 0x02
FLAG_MLS_WELCOME_PENDING = 0x04
FLAG_CONFIG_REFRESH = 0x08

WIRE_REGEX = re.compile(r"^[A-Za-z0-9_-]{32}$")


@dataclass(frozen=True)
class DecodedTickle:
    version: int
    flags: int
    timestamp_sec: int
    mac_trunc16: bytes


def decode_secret_material(
    hmac_secret_b64url: str | None = None,
    hmac_secret_hex: str | None = None,
) -> bytes:
    """Decodes a >= 16-byte HMAC secret from Base64url (PushTokenRegistrar) or hex."""
    if hmac_secret_b64url:
        raw = hmac_secret_b64url.strip()
        pad = "=" * ((4 - len(raw) % 4) % 4)
        secret = base64.urlsafe_b64decode(raw + pad)
    elif hmac_secret_hex:
        secret = bytes.fromhex(hmac_secret_hex.strip())
    else:
        raise ValueError("Missing hmacSecretBase64Url or pushTickleSecretHex")

    if len(secret) < MIN_SECRET_BYTES:
        raise ValueError(
            f"Push tickle HMAC secret must be at least {MIN_SECRET_BYTES} bytes, got {len(secret)}"
        )
    return secret


def build_push_tickle(
    secret: bytes,
    timestamp_sec: int | None = None,
    flags: int = FLAG_PAGER_PENDING,
    version: int = PROTOCOL_VERSION,
) -> str:
    """Constructs the exact 24-byte authenticated frame and encodes as 32 ASCII Base64url chars."""
    if len(secret) < MIN_SECRET_BYTES:
        raise ValueError(f"Secret must be >= {MIN_SECRET_BYTES} bytes")
    if not (0 <= version <= 0xFF):
        raise ValueError(f"Invalid tickle version: {version}")
    if not (0 <= flags <= 0xFF):
        raise ValueError(f"Invalid tickle flags: {flags}")

    ts = int(time.time()) if timestamp_sec is None else int(timestamp_sec)
    if not (0 <= ts <= MAX_UINT48_TIMESTAMP):
        raise ValueError(f"Timestamp out of uint48 range: {ts}")

    header = bytes([version, flags]) + ts.to_bytes(6, "big")
    mac_trunc16 = hmac.new(secret, header, hashlib.sha256).digest()[:MAC_TRUNC_BYTES]
    frame = header + mac_trunc16
    assert len(frame) == RAW_FRAME_BYTES

    wire = base64.urlsafe_b64encode(frame).decode("ascii").rstrip("=")
    if len(wire) != WIRE_BASE64URL_LENGTH or not WIRE_REGEX.fullmatch(wire):
        raise RuntimeError(f"Invariant violation: invalid wire tickle {wire!r}")
    return wire


def verify_push_tickle(
    wire_payload: str | bytes,
    secret: bytes,
    now_epoch_sec: int | None = None,
    max_skew_sec: int = DEFAULT_REPLAY_WINDOW_SEC,
) -> DecodedTickle:
    """Validates wire syntax, constant-time HMAC-SHA256[:16], version, and replay window."""
    if len(secret) < MIN_SECRET_BYTES:
        raise ValueError("Invalid secret length")

    if isinstance(wire_payload, bytes):
        try:
            text = wire_payload.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError("Push tickle contains non-ASCII bytes") from exc
    else:
        text = wire_payload

    if len(text) != WIRE_BASE64URL_LENGTH or not WIRE_REGEX.fullmatch(text):
        raise ValueError(
            f"Push tickle must match ^[A-Za-z0-9_-]{{32}}$, got len={len(text)}"
        )

    frame = base64.urlsafe_b64decode(text)
    if len(frame) != RAW_FRAME_BYTES:
        raise ValueError(f"Decoded tickle must be {RAW_FRAME_BYTES} bytes, got {len(frame)}")

    version = frame[0]
    if version != PROTOCOL_VERSION:
        raise ValueError(f"Unsupported tickle version: {version}")

    flags = frame[1]
    timestamp_sec = int.from_bytes(frame[2:8], "big")
    received_mac = frame[8:24]

    expected_mac = hmac.new(secret, frame[:HEADER_BYTES], hashlib.sha256).digest()[
        :MAC_TRUNC_BYTES
    ]
    if not hmac.compare_digest(expected_mac, received_mac):
        raise ValueError("HMAC verification failed")

    now_sec = int(time.time()) if now_epoch_sec is None else int(now_epoch_sec)
    skew = abs(now_sec - timestamp_sec)
    if skew > max_skew_sec:
        raise ValueError(f"Replay window exceeded: skew={skew}s > {max_skew_sec}s")

    return DecodedTickle(
        version=version,
        flags=flags,
        timestamp_sec=timestamp_sec,
        mac_trunc16=received_mac,
    )
