"""LightRCS Lab UnifiedPush HTTP Relay (8085/tcp).

Receives offline message notifications from `kamailio-ims` and `acs-kds-msrp`,
constructs the opaque 32-character pure-ASCII Base64url HMAC tickle (`tickle.py`),
and POSTs it to the registered UnifiedPush endpoint (e.g. LightOS Emulator's
`http://host.docker.internal:8090/push/{token}` via `adb forward tcp:8090 tcp:8090`,
or LightOS's production UnifiedPush gateway).

LightOS gateway hygiene (`lightphone/light-sdk#243`):
  - LightOS's production UnifiedPush gateway drops requests carrying a `Content-Type`
    header and strips payloads down to `{}` (`0x7b 0x7d`) or empty bytes.
  - `EmulatorHttpServer.kt:226` (`call.receiveText()` on Ktor 3.4.2) defaults missing
    `Content-Type` to UTF-8 and reads the raw `ByteReadChannel`, so omitting
    `Content-Type` is safe for BOTH LightOS production and the local Android Emulator.
  - Supports `omitContentType` (per-registration / per-notify / `PUSH_OMIT_CONTENT_TYPE`)
    and `wakeupOnly` (`content=b"{}"` with no `Content-Type` header) for testing LightOS
    wakeup-only stripping locally.
"""

from __future__ import annotations

import logging
import os
import time
from collections import deque
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, HTTPException, Query, Request
from pydantic import BaseModel, Field

from tickle import (
    FLAG_PAGER_PENDING,
    PROTOCOL_VERSION,
    WIRE_REGEX,
    build_push_tickle,
    decode_secret_material,
)

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s [push-relay] %(levelname)s %(message)s",
)
logger = logging.getLogger("push-relay")

app = FastAPI(title="LightRCS UnifiedPush Relay", version="0.1.0")


OPAQUE_WAKEUP_BODY: bytes = b"{}"
MAX_OPAQUE_WAKEUP_BYTES: int = 8
_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSY_ENV_VALUES = frozenset({"0", "false", "no", "off"})
_LOCAL_PUSH_HOSTS = frozenset(
    {"localhost", "127.0.0.1", "::1", "host.docker.internal", "push-relay"}
)


@dataclass
class RegisteredTarget:
    sip_uri: str
    msisdn_e164: str
    push_endpoint: str
    hmac_secret: bytes
    tickle_version: int
    registered_at_ms: int
    omit_content_type: bool | None = None
    wakeup_only: bool = False


# Keyed by normalized lowercase sip_uri (e.g. "sip:+15550100100@ims.lab.local")
_REGISTRATIONS: dict[str, RegisteredTarget] = {}
_DELIVERIES: deque[dict[str, Any]] = deque(maxlen=200)
_MOCK_SINK_RECEIVED: dict[str, deque[dict[str, Any]]] = {}


def normalize_sip_uri(raw: str) -> str:
    uri = raw.strip().strip("<>").split(";", 1)[0].strip().lower()
    if not uri:
        raise ValueError("Empty SIP URI")
    if uri.startswith("sips:"):
        uri = "sip:" + uri[5:]
    if not uri.startswith("sip:"):
        if "@" in uri:
            uri = f"sip:{uri}"
        else:
            uri = f"sip:{uri}@ims.lab.local"
    return uri


def validate_push_endpoint(url: str) -> str:
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("pushEndpoint must be a valid http:// or https:// URL")
    return cleaned


def is_local_push_endpoint(url: str) -> bool:
    """Returns True for local/emulator/docker-lab push endpoints."""
    host = (urlparse(url.strip()).hostname or "").strip().lower()
    return host in _LOCAL_PUSH_HOSTS or host.endswith(".local")


def should_omit_content_type(
    push_endpoint: str,
    explicit_omit: bool | None = None,
    *,
    wakeup_only: bool = False,
    env_value: str | None = None,
) -> bool:
    """Determines whether to omit the HTTP `Content-Type` header on outbound push POSTs.

    LightOS production UnifiedPush gateways (`lightphone/light-sdk#243`) drop requests
    carrying a `Content-Type` header, while Ktor's `EmulatorHttpServer.kt` `receiveText()`
    and FastAPI's mock sink accept POSTs without `Content-Type` cleanly.
    - `wakeup_only=True`: ALWAYS omits `Content-Type`.
    - `explicit_omit` (`True`/`False`): honors explicit registration or notify override.
    - `PUSH_OMIT_CONTENT_TYPE=auto`: omits for non-local/LightOS endpoints.
    - `PUSH_OMIT_CONTENT_TYPE=0|false|no|off`: includes `text/plain; charset=utf-8`.
    - Unset / `1|true|yes|on`: omits `Content-Type` (safe default everywhere).
    """
    if wakeup_only:
        return True
    if explicit_omit is not None:
        return bool(explicit_omit)

    raw_env = os.environ.get("PUSH_OMIT_CONTENT_TYPE") if env_value is None else env_value
    if raw_env is None or not raw_env.strip():
        return True

    val = raw_env.strip().lower()
    if val == "auto":
        return not is_local_push_endpoint(push_endpoint)
    if val in _FALSY_ENV_VALUES:
        return False
    if val in _TRUTHY_ENV_VALUES:
        return True
    return True


def should_use_wakeup_only(
    explicit_wakeup_only: bool | None = None,
    *,
    env_value: str | None = None,
) -> bool:
    """Resolves whether to emit LightOS-style `{}` wakeup-only payloads."""
    if explicit_wakeup_only is not None:
        return bool(explicit_wakeup_only)
    raw_env = os.environ.get("PUSH_WAKEUP_ONLY") if env_value is None else env_value
    return bool(raw_env is not None and raw_env.strip().lower() in _TRUTHY_ENV_VALUES)


def is_opaque_empty_wakeup(raw_bytes: bytes) -> bool:
    """Matches `PushSyncCoordinator.isOpaqueEmptyWakeup` byte-for-byte."""
    if len(raw_bytes) == 0:
        return True
    if len(raw_bytes) > MAX_OPAQUE_WAKEUP_BYTES:
        return False
    return raw_bytes.strip(b" \t\r\n") == OPAQUE_WAKEUP_BODY


def build_push_delivery_request(
    push_endpoint: str,
    wire_tickle: str,
    *,
    omit_content_type: bool | None = None,
    wakeup_only: bool = False,
    env_omit_content_type: str | None = None,
) -> tuple[bytes, dict[str, str], str, bool]:
    """Builds `(body_bytes, headers, wire_payload_text, content_type_omitted)` for outbound POST."""
    effective_omit = should_omit_content_type(
        push_endpoint,
        explicit_omit=omit_content_type,
        wakeup_only=wakeup_only,
        env_value=env_omit_content_type,
    )
    if wakeup_only:
        body_bytes = OPAQUE_WAKEUP_BODY
        wire_text = "{}"
    else:
        if not WIRE_REGEX.fullmatch(wire_tickle):
            raise ValueError("Wire tickle invariant violated")
        body_bytes = wire_tickle.encode("ascii")
        wire_text = wire_tickle

    headers: dict[str, str] = (
        {} if effective_omit else {"Content-Type": "text/plain; charset=utf-8"}
    )
    return body_bytes, headers, wire_text, effective_omit


class RegisterRequest(BaseModel):
    # Canonical fields from PushTokenRegistrar.kt + flexible aliases
    impuSipUri: str | None = None
    sipUri: str | None = None
    sip_uri: str | None = None
    msisdnE164: str = ""
    pushEndpoint: str | None = None
    pushUrl: str | None = None
    hmacSecretBase64Url: str | None = None
    pushTickleSecretHex: str | None = None
    tickleVersion: int = Field(default=PROTOCOL_VERSION, ge=1, le=255)
    pubKey: str | None = None
    authSecret: str | None = None
    omitContentType: bool | None = None
    wakeupOnly: bool | None = None


class NotifyRequest(BaseModel):
    sipUri: str | None = None
    impuSipUri: str | None = None
    sip_uri: str | None = None
    flags: int = Field(default=FLAG_PAGER_PENDING, ge=0, le=255)
    reason: str = "offline-message"
    timestampSec: int | None = None
    omitContentType: bool | None = None
    wakeupOnly: bool | None = None


@app.get("/health")
async def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "push-relay",
        "registeredUsers": len(_REGISTRATIONS),
        "deliveriesRecorded": len(_DELIVERIES),
    }


@app.post("/register", status_code=200)
async def register_push_target(req: RegisterRequest) -> dict[str, Any]:
    raw_uri = req.impuSipUri or req.sipUri or req.sip_uri
    raw_url = req.pushEndpoint or req.pushUrl
    if not raw_uri or not raw_url:
        raise HTTPException(status_code=400, detail="impuSipUri and pushEndpoint are required")

    effective_wakeup_only = should_use_wakeup_only(req.wakeupOnly)
    try:
        sip_uri = normalize_sip_uri(raw_uri)
        push_endpoint = validate_push_endpoint(raw_url)
        if req.hmacSecretBase64Url or req.pushTickleSecretHex or not effective_wakeup_only:
            secret = decode_secret_material(
                hmac_secret_b64url=req.hmacSecretBase64Url,
                hmac_secret_hex=req.pushTickleSecretHex,
            )
        else:
            secret = b""
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now_ms = int(time.time() * 1000)
    effective_omit_ct = should_omit_content_type(
        push_endpoint,
        explicit_omit=req.omitContentType,
        wakeup_only=effective_wakeup_only,
    )
    _REGISTRATIONS[sip_uri] = RegisteredTarget(
        sip_uri=sip_uri,
        msisdn_e164=req.msisdnE164,
        push_endpoint=push_endpoint,
        hmac_secret=secret,
        tickle_version=req.tickleVersion,
        registered_at_ms=now_ms,
        omit_content_type=req.omitContentType,
        wakeup_only=effective_wakeup_only,
    )
    # Never log hmac_secret!
    logger.info(
        "Registered UnifiedPush target for %s -> %s (omitContentType=%s, wakeupOnly=%s)",
        sip_uri,
        push_endpoint,
        effective_omit_ct,
        effective_wakeup_only,
    )
    return {
        "registered": True,
        "sipUri": sip_uri,
        "pushEndpoint": push_endpoint,
        "omitContentType": effective_omit_ct,
        "wakeupOnly": effective_wakeup_only,
        "registeredAtEpochMs": now_ms,
    }


@app.post("/notify")
async def notify_peer(req: NotifyRequest) -> dict[str, Any]:
    raw_uri = req.sipUri or req.impuSipUri or req.sip_uri
    if not raw_uri:
        raise HTTPException(status_code=400, detail="sipUri is required")

    try:
        sip_uri = normalize_sip_uri(raw_uri)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    target = _REGISTRATIONS.get(sip_uri)
    if target is None:
        logger.info("No push target registered for %s (reason=%s)", sip_uri, req.reason)
        return {
            "delivered": False,
            "sipUri": sip_uri,
            "reason": "unregistered",
        }

    ts_sec = int(time.time()) if req.timestampSec is None else int(req.timestampSec)
    effective_wakeup_only = (
        target.wakeup_only if req.wakeupOnly is None else bool(req.wakeupOnly)
    )
    explicit_omit_ct = (
        target.omit_content_type
        if req.omitContentType is None
        else bool(req.omitContentType)
    )

    if not effective_wakeup_only and not target.hmac_secret:
        raise HTTPException(
            status_code=400,
            detail="Target registered in wakeupOnly mode without HMAC secret",
        )

    wire_tickle = (
        ""
        if effective_wakeup_only
        else build_push_tickle(
            secret=target.hmac_secret,
            timestamp_sec=ts_sec,
            flags=req.flags,
            version=target.tickle_version,
        )
    )
    body_bytes, req_headers, wire_text, content_type_omitted = build_push_delivery_request(
        push_endpoint=target.push_endpoint,
        wire_tickle=wire_tickle,
        omit_content_type=explicit_omit_ct,
        wakeup_only=effective_wakeup_only,
    )

    http_status: int | None = None
    error_msg: str | None = None
    delivered = False

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            if req_headers:
                resp = await client.post(
                    target.push_endpoint,
                    content=body_bytes,
                    headers=req_headers,
                )
            else:
                # Omit Content-Type cleanly so LightOS production gateways do not drop the POST
                # (lightphone/light-sdk#243); EmulatorHttpServer.kt receiveText() accepts this too.
                resp = await client.post(
                    target.push_endpoint,
                    content=body_bytes,
                )
            http_status = resp.status_code
            delivered = 200 <= resp.status_code < 300
    except Exception as exc:  # noqa: BLE001
        error_msg = f"{type(exc).__name__}: {exc}"
        logger.warning("Push POST to %s failed: %s", target.push_endpoint, error_msg)

    record = {
        "sipUri": sip_uri,
        "pushEndpoint": target.push_endpoint,
        "flags": req.flags,
        "timestampSec": ts_sec,
        "reason": req.reason,
        "wirePayload": wire_text,
        "wireLength": len(wire_text),
        "wakeupOnly": effective_wakeup_only,
        "contentTypeOmitted": content_type_omitted,
        "httpStatus": http_status,
        "delivered": delivered,
        "error": error_msg,
        "sentAtEpochMs": int(time.time() * 1000),
    }
    _DELIVERIES.append(record)
    logger.info(
        "Sent %s push wakeup for %s (flags=0x%02x, omitContentType=%s, status=%s)",
        "wakeup-only {}" if effective_wakeup_only else "32-char ASCII tickle",
        sip_uri,
        req.flags,
        content_type_omitted,
        http_status,
    )
    return record


@app.get("/debug/deliveries")
async def list_deliveries(sip_uri: str | None = Query(default=None)) -> dict[str, Any]:
    items = list(_DELIVERIES)
    if sip_uri:
        norm = normalize_sip_uri(sip_uri)
        items = [d for d in items if d["sipUri"] == norm]
    return {"count": len(items), "deliveries": items}


@app.post("/debug/mock-sink/{token}")
async def mock_emulator_push_sink(token: str, request: Request) -> dict[str, Any]:
    """Simulates EmulatorHttpServer.kt:226 (`call.receiveText()` -> `body.toByteArray()`).

    Used by automated smoke tests when no live Android Emulator is attached on port 8090,
    proving the 32-char ASCII Base64url tickle survives UTF-8 text roundtrip with zero U+FFFD.
    """
    raw_bytes = await request.body()
    # Exact simulation of Ktor receiveText() UTF-8 decoding with replacement char
    decoded_text = raw_bytes.decode("utf-8", errors="replace")
    reencoded = decoded_text.encode("utf-8")
    had_replacement = "\ufffd" in decoded_text or reencoded != raw_bytes

    bucket = _MOCK_SINK_RECEIVED.setdefault(token, deque(maxlen=50))
    entry = {
        "token": token,
        "wirePayload": decoded_text,
        "byteLength": len(raw_bytes),
        "pureAsciiBase64Url": bool(WIRE_REGEX.fullmatch(decoded_text)),
        "opaqueEmptyWakeup": is_opaque_empty_wakeup(raw_bytes),
        "contentTypeHeader": request.headers.get("content-type"),
        "corruptedByUtf8Roundtrip": had_replacement,
        "receivedAtEpochMs": int(time.time() * 1000),
    }
    bucket.append(entry)
    return entry


@app.get("/debug/mock-sink/{token}")
async def get_mock_sink_entries(token: str) -> dict[str, Any]:
    items = list(_MOCK_SINK_RECEIVED.get(token, ()))
    return {"token": token, "count": len(items), "received": items}
