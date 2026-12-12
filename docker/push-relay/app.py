"""LightRCS Lab UnifiedPush HTTP Relay (8085/tcp).

Receives offline message notifications from `kamailio-ims` and `acs-kds-msrp`,
constructs the opaque 32-character pure-ASCII Base64url HMAC tickle (`tickle.py`),
and POSTs it to the registered UnifiedPush endpoint (e.g. LightOS Emulator's
`http://host.docker.internal:8090/push/{token}` via `adb forward tcp:8090 tcp:8090`).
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


@dataclass
class RegisteredTarget:
    sip_uri: str
    msisdn_e164: str
    push_endpoint: str
    hmac_secret: bytes
    tickle_version: int
    registered_at_ms: int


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


class NotifyRequest(BaseModel):
    sipUri: str | None = None
    impuSipUri: str | None = None
    sip_uri: str | None = None
    flags: int = Field(default=FLAG_PAGER_PENDING, ge=0, le=255)
    reason: str = "offline-message"
    timestampSec: int | None = None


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

    try:
        sip_uri = normalize_sip_uri(raw_uri)
        push_endpoint = validate_push_endpoint(raw_url)
        secret = decode_secret_material(
            hmac_secret_b64url=req.hmacSecretBase64Url,
            hmac_secret_hex=req.pushTickleSecretHex,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now_ms = int(time.time() * 1000)
    _REGISTRATIONS[sip_uri] = RegisteredTarget(
        sip_uri=sip_uri,
        msisdn_e164=req.msisdnE164,
        push_endpoint=push_endpoint,
        hmac_secret=secret,
        tickle_version=req.tickleVersion,
        registered_at_ms=now_ms,
    )
    # Never log hmac_secret!
    logger.info("Registered UnifiedPush target for %s -> %s", sip_uri, push_endpoint)
    return {
        "registered": True,
        "sipUri": sip_uri,
        "pushEndpoint": push_endpoint,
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
    wire_tickle = build_push_tickle(
        secret=target.hmac_secret,
        timestamp_sec=ts_sec,
        flags=req.flags,
        version=target.tickle_version,
    )
    assert WIRE_REGEX.fullmatch(wire_tickle), "Wire tickle invariant violated"

    http_status: int | None = None
    error_msg: str | None = None
    delivered = False

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            # Body is strictly the 32 pure-ASCII Base64url chars (zero plaintext/PII)
            resp = await client.post(
                target.push_endpoint,
                content=wire_tickle.encode("ascii"),
                headers={"Content-Type": "text/plain; charset=utf-8"},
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
        "wirePayload": wire_tickle,
        "wireLength": len(wire_tickle),
        "httpStatus": http_status,
        "delivered": delivered,
        "error": error_msg,
        "sentAtEpochMs": int(time.time() * 1000),
    }
    _DELIVERIES.append(record)
    logger.info(
        "Sent 32-char ASCII push tickle for %s (flags=0x%02x, status=%s)",
        sip_uri,
        req.flags,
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
        "corruptedByUtf8Roundtrip": had_replacement,
        "receivedAtEpochMs": int(time.time() * 1000),
    }
    bucket.append(entry)
    return entry


@app.get("/debug/mock-sink/{token}")
async def get_mock_sink_entries(token: str) -> dict[str, Any]:
    items = list(_MOCK_SINK_RECEIVED.get(token, ()))
    return {"token": token, "count": len(items), "received": items}
