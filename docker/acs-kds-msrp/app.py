"""LightRCS Lab GSMA UP 3.0 HTTPS Control Plane (`acs-kds-msrp`, 8443/tcp TLS 1.3).

Exposes:
  - `GET  /acs/config`                     GSMA RCC.14 `<wap-provisioningdoc>` XML (OTP + disable=1)
  - `POST /kds/v1/keypackages`             GSMA RCC.16 MLS KeyPackage batch upload
  - `GET  /kds/v1/keypackages/{sip_uri}`   Atomic one-time KeyPackage claim
  - `POST /kds/v1/groups/{group_id}/welcome` MLS Welcome + epoch conflict check (`409`)
  - `GET  /kds/v1/groups/welcomes/{sip_uri}` Drain pending MLS Welcomes
  - `POST /ft/v1/upload`                   GSMA RCC.07 HTTP-FT upload (raw binary or multipart)
  - `GET  /ft/v1/download/{file_id}`       HTTP-FT encrypted blob download
  - `POST /push/register`                  Register UnifiedPush URL + HMAC secret -> `push-relay`
  - `GET  /mailbox/drain`                  Drain offline pager + session-mode MSRP mailbox
  - `POST /mailbox/ack`                    Explicit mailbox acknowledgement
  - `POST /internal/msilo-hook`            Kamailio offline pager-mode mirror hook
  - `GET  /health`                         Health + lab telemetry
"""

from __future__ import annotations

import base64
from collections import deque
import hashlib
import logging
import os
import re
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

import httpx
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from rcc14_xml import (
    build_disabled_wap_xml,
    build_otp_prompt_wap_xml,
    build_provisioned_wap_xml,
    normalize_e164,
)
from store import (
    LAB_HOME_DOMAIN,
    PUSH_RELAY_URL,
    STATE,
    PendingWelcomeEntry,
    normalize_sip_uri,
)

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s [acs-kds-msrp] %(levelname)s %(message)s",
)
logger = logging.getLogger("acs-kds-msrp")

LAB_IMS_HOST = os.environ.get("LAB_IMS_HOST", "ims.lab.local")
LAB_ACS_HOST = os.environ.get("LAB_ACS_HOST", "acs.lab.local")
LAB_SIP_PORT = int(os.environ.get("LAB_SIP_PORT", "5061"))
LAB_ACS_PORT = int(os.environ.get("LAB_ACS_PORT", "8443"))
LAB_MSRP_PORT = int(os.environ.get("LAB_MSRP_PORT", "2855"))
LAB_OTP_CODE = os.environ.get("LAB_OTP_CODE", "123456")

MAX_FT_BYTES = 104_857_600  # 100 MiB GSMA UP 3.0 cap
FT_STORAGE_DIR = Path(os.environ.get("FT_STORAGE_DIR", "/tmp/lightrcs-ft"))
FT_STORAGE_DIR.mkdir(parents=True, exist_ok=True)
SAFE_FILE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{4,64}$")

FLAG_PAGER_PENDING = 0x01
FLAG_MSRP_PENDING = 0x02
FLAG_MLS_WELCOME_PENDING = 0x04

app = FastAPI(title="LightRCS GSMA UP 3.0 ACS / KDS / HTTP-FT / MSRP Focus", version="0.1.0")


def _resolve_public_host(request: Request, explicit_host: str | None, fallback: str) -> str:
    if explicit_host and explicit_host.strip():
        return explicit_host.strip()
    hdr_host = (request.headers.get("host") or "").split(":", 1)[0].strip()
    if hdr_host and hdr_host not in ("0.0.0.0",):
        return hdr_host
    return fallback


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------


@app.get("/health")
async def health() -> dict[str, Any]:
    async with STATE.lock:
        kp_total = sum(len(q) for q in STATE.key_packages.values())
        mailbox_total = sum(len(q) for q in STATE.mailbox.values())
        welcomes_total = sum(len(q) for q in STATE.pending_welcomes.values())
    return {
        "status": "ok",
        "service": "acs-kds-msrp",
        "httpsPort": LAB_ACS_PORT,
        "msrpTlsPort": LAB_MSRP_PORT,
        "keyPackagesStored": kp_total,
        "mailboxQueued": mailbox_total,
        "welcomesQueued": welcomes_total,
        "ftFilesStored": len(STATE.ft_files),
        "msrpBuffered": STATE.msrp_messages_buffered,
        "msrpRelayed": STATE.msrp_messages_relayed,
    }


# ---------------------------------------------------------------------------
# GSMA RCC.14 Auto-Configuration Server (ACS)
# ---------------------------------------------------------------------------


@app.get("/acs/config")
async def get_acs_config(
    request: Request,
    vers: int = Query(default=0),
    msisdn: str = Query(default="+15550100100"),
    disable: str | None = Query(default=None),
    require_otp: str | None = Query(default=None),
    otp: str | None = Query(default=None),
    OTP: str | None = Query(default=None),
    host: str | None = Query(default=None),
) -> Response:
    """Returns GSMA RCC.14 `<wap-provisioningdoc>` XML matching `WapProvisioningParser.kt`."""
    norm_msisdn = normalize_e164(msisdn)

    # 1. Carrier-disabled test vector (`?disable=1` -> version=0 -> DisabledByCarrier)
    if disable and disable.strip().lower() in ("1", "true", "yes", "-1", "-2"):
        ver = -1 if disable.strip() == "-1" else (-2 if disable.strip() == "-2" else 0)
        return Response(
            content=build_disabled_wap_xml(version=ver),
            media_type="application/vnd.wap.connectivity-xml; charset=utf-8",
            status_code=200,
        )

    # 2. Optional SMS-OTP challenge flow (`?require_otp=1` -> HTTP 202 + Set-Cookie + Retry-After)
    supplied_otp = (OTP or otp or "").strip()
    wants_otp = bool(require_otp and require_otp.strip().lower() in ("1", "true", "yes"))
    if wants_otp:
        if not supplied_otp:
            session_id = secrets.token_hex(12)
            async with STATE.lock:
                STATE.otp_sessions[session_id] = {
                    "msisdn": norm_msisdn,
                    "otp": LAB_OTP_CODE,
                    "created_at": time.time(),
                }
            resp = Response(
                content=build_otp_prompt_wap_xml(retry_after_sec=30),
                media_type="application/vnd.wap.connectivity-xml; charset=utf-8",
                status_code=202,
                headers={
                    "Retry-After": "30",
                    "X-LightRCS-Lab-OTP": LAB_OTP_CODE,
                },
            )
            resp.set_cookie(
                key="acs_session",
                value=session_id,
                path="/acs",
                secure=True,
                httponly=True,
            )
            return resp
        if supplied_otp != LAB_OTP_CODE:
            return Response(
                content=build_otp_prompt_wap_xml(retry_after_sec=15),
                media_type="application/vnd.wap.connectivity-xml; charset=utf-8",
                status_code=401,
                headers={"Retry-After": "15"},
            )

    effective_acs_host = _resolve_public_host(request, host, LAB_ACS_HOST)
    effective_ims_host = host.strip() if (host and host.strip()) else (
        effective_acs_host if effective_acs_host in ("localhost", "127.0.0.1", "10.0.2.2") else LAB_IMS_HOST
    )
    next_version = max(1, vers) if vers > 0 else 1

    xml_body = build_provisioned_wap_xml(
        msisdn_e164=norm_msisdn,
        version=next_version,
        validity_seconds=86400,
        home_domain=LAB_HOME_DOMAIN,
        sip_proxy_host=effective_ims_host,
        sip_proxy_port=LAB_SIP_PORT,
        acs_host=effective_acs_host,
        acs_port=LAB_ACS_PORT,
        msrp_relay_host=effective_acs_host,
        msrp_relay_port=LAB_MSRP_PORT,
        max_file_size_bytes=MAX_FT_BYTES,
        mls_enabled=True,
    )
    return Response(
        content=xml_body,
        media_type="application/vnd.wap.connectivity-xml; charset=utf-8",
        status_code=200,
    )


# ---------------------------------------------------------------------------
# GSMA RCC.16 MLS Key Distribution Service (KDS)
# ---------------------------------------------------------------------------


class KdsUploadKeyPackagesReq(BaseModel):
    sipUri: str | None = None
    sip_uri: str | None = None
    cipherSuite: int = Field(default=1, ge=1, le=65535)
    keyPackagesBase64: list[str] | None = None
    key_packages_b64: list[str] | None = None
    keyPackageBase64: str | None = None


class KdsPostWelcomeReq(BaseModel):
    groupIdHex: str | None = None
    epoch: int = Field(default=1, ge=0)
    era: int = Field(default=1, ge=0)
    senderSipUri: str = ""
    recipientSipUris: list[str] | None = None
    recipientSipUri: str | None = None
    welcomeBase64: str
    commitBase64: str | None = None
    groupInfoBase64: str | None = None


@app.post("/kds/v1/keypackages", status_code=201)
@app.post("/kds/v1/kds/v1/keypackages", status_code=201)
async def kds_upload_keypackages(req: KdsUploadKeyPackagesReq) -> dict[str, Any]:
    raw_uri = req.sipUri or req.sip_uri
    if not raw_uri:
        raise HTTPException(status_code=400, detail="sipUri is required")
    pkgs = req.keyPackagesBase64 or req.key_packages_b64
    if not pkgs and req.keyPackageBase64:
        pkgs = [req.keyPackageBase64]
    if not pkgs:
        raise HTTPException(status_code=400, detail="keyPackagesBase64 must be non-empty")

    try:
        stored, avail, refs = await STATE.store_key_packages(raw_uri, req.cipherSuite, pkgs)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=f"Invalid Base64 KeyPackage: {exc}") from exc

    norm_uri = normalize_sip_uri(raw_uri)
    logger.info("KDS stored %d KeyPackage(s) for %s (available=%d)", stored, norm_uri, avail)
    return {
        "sipUri": norm_uri,
        "storedCount": stored,
        "availableCount": avail,
        "refHashes": refs,
    }


@app.get("/kds/v1/keypackages/{sip_uri:path}")
@app.get("/kds/v1/kds/v1/keypackages/{sip_uri:path}")
async def kds_fetch_keypackage(
    sip_uri: str,
    consume: int = Query(default=1),
) -> dict[str, Any]:
    entry, remaining = await STATE.pop_key_package(sip_uri, consume=(consume != 0))
    if entry is None:
        raise HTTPException(status_code=404, detail=f"No KeyPackages available for {sip_uri}")
    return {
        "sipUri": entry.sip_uri,
        "cipherSuite": entry.cipher_suite,
        "keyPackageBase64": entry.key_package_b64,
        "refHashHex": entry.ref_hash_hex,
        "remaining": remaining,
    }


@app.post("/kds/v1/groups/{group_id}/welcome", status_code=201)
@app.post("/kds/v1/kds/v1/groups/{group_id}/welcome", status_code=201)
async def kds_post_welcome(group_id: str, req: KdsPostWelcomeReq) -> Response:
    gid = (req.groupIdHex or group_id).strip().lower()
    if not gid:
        raise HTTPException(status_code=400, detail="groupId is required")

    recipients = list(req.recipientSipUris or [])
    if req.recipientSipUri:
        recipients.append(req.recipientSipUri)
    norm_recipients = [normalize_sip_uri(r) for r in recipients if r.strip()]
    if not norm_recipients:
        raise HTTPException(status_code=400, detail="recipientSipUris must be non-empty")

    try:
        welcome_bytes = base64.b64decode(req.welcomeBase64, validate=True)
        if not welcome_bytes:
            raise ValueError("Empty welcomeBase64")
        commit_bytes = (
            base64.b64decode(req.commitBase64, validate=True) if req.commitBase64 else None
        )
        if req.groupInfoBase64:
            base64.b64decode(req.groupInfoBase64, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=f"Invalid Base64 MLS payload: {exc}") from exc

    sender_norm = normalize_sip_uri(req.senderSipUri) if req.senderSipUri else ""

    async with STATE.lock:
        current_epoch = STATE.group_epochs.get(gid)
        if current_epoch is not None and req.epoch <= current_epoch:
            return JSONResponse(
                status_code=409,
                content={
                    "accepted": False,
                    "groupIdHex": gid,
                    "epoch": req.epoch,
                    "conflictCurrentEpoch": current_epoch,
                },
            )
        STATE.group_epochs[gid] = req.epoch
        members_to_index = list(norm_recipients)
        if sender_norm:
            members_to_index.append(sender_norm)
        STATE.register_group_members_locked(gid, members_to_index)
        if group_id.strip().lower() != gid:
            STATE.register_group_members_locked(group_id, members_to_index)

        created_ids: list[str] = []
        for r in norm_recipients:
            wid = str(uuid.uuid4())
            created_ids.append(wid)
            entry = PendingWelcomeEntry(
                id=wid,
                group_id_hex=gid,
                epoch=req.epoch,
                era=req.era,
                sender_sip_uri=sender_norm,
                welcome_b64=base64.b64encode(welcome_bytes).decode("ascii"),
                group_info_b64=req.groupInfoBase64,
            )
            STATE.pending_welcomes.setdefault(r, deque(maxlen=100)).append(entry)

    # Also mirror optional Commit into /mailbox/drain and trigger push-relay for each recipient
    for r in norm_recipients:
        if commit_bytes:
            await STATE.enqueue_mailbox(
                recipient_sip_uri=r,
                message_id=str(uuid.uuid4()),
                contribution_id=gid,
                sender_sip_uri=sender_norm or f"sip:focus@{LAB_HOME_DOMAIN}",
                recipient_uris=norm_recipients,
                is_group=len(norm_recipients) > 1,
                content_type="message/mls",
                raw_payload=commit_bytes,
                transport_mode="kds-commit",
            )
        await STATE.notify_push_relay(
            sip_uri=r,
            flags=FLAG_MLS_WELCOME_PENDING | FLAG_MSRP_PENDING,
            reason=f"kds-welcome-epoch-{req.epoch}",
        )

    return JSONResponse(
        status_code=201,
        content={
            "accepted": True,
            "groupIdHex": gid,
            "epoch": req.epoch,
            "welcomeIds": created_ids,
        },
    )


@app.get("/kds/v1/groups/welcomes/{sip_uri:path}")
@app.get("/kds/v1/kds/v1/groups/welcomes/{sip_uri:path}")
async def kds_fetch_welcomes(
    sip_uri: str,
    consume: int = Query(default=1),
) -> dict[str, Any]:
    norm = normalize_sip_uri(sip_uri)
    async with STATE.lock:
        bucket = STATE.pending_welcomes.get(norm)
        if not bucket:
            items: list[dict[str, Any]] = []
        else:
            items = [e.to_kds_dict() for e in bucket]
            if consume != 0:
                bucket.clear()
    return {"sipUri": norm, "welcomes": items}


# ---------------------------------------------------------------------------
# GSMA RCC.07 HTTP File Transfer (HTTP-FT)
# ---------------------------------------------------------------------------


@app.post("/ft/v1/upload", status_code=201)
async def ft_upload(request: Request) -> Response:
    content_type = (request.headers.get("content-type") or "application/octet-stream").lower()
    file_name = request.headers.get("x-file-name") or "attachment.bin"

    if content_type.startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("file")
        if upload is None or not hasattr(upload, "read"):
            raise HTTPException(status_code=400, detail="Missing multipart 'file' field")
        data = await upload.read()
        if getattr(upload, "filename", None):
            file_name = str(upload.filename)
        stored_ct = getattr(upload, "content_type", None) or "application/octet-stream"
    else:
        data = await request.body()
        stored_ct = request.headers.get("content-type") or "application/octet-stream"

    if not data:
        raise HTTPException(status_code=400, detail="Empty upload body")
    if len(data) > MAX_FT_BYTES:
        raise HTTPException(status_code=413, detail=f"File exceeds {MAX_FT_BYTES}-byte UP 3.0 cap")

    sha256_hex = hashlib.sha256(data).hexdigest()
    expected_sha = (request.headers.get("x-rcs-ciphertext-sha256") or "").strip().lower()
    if expected_sha and expected_sha != sha256_hex:
        raise HTTPException(status_code=400, detail="X-RCS-Ciphertext-SHA256 mismatch")

    req_file_id = (request.headers.get("x-rcs-file-id") or "").strip()
    if req_file_id and SAFE_FILE_ID_RE.fullmatch(req_file_id):
        file_id = req_file_id
    else:
        file_id = uuid.uuid4().hex

    target_path = (FT_STORAGE_DIR / file_id).resolve()
    if target_path.parent != FT_STORAGE_DIR.resolve():
        raise HTTPException(status_code=400, detail="Invalid file ID")
    target_path.write_bytes(data)

    valid_until_dt = datetime.now(timezone.utc) + timedelta(days=7)
    valid_until_ms = int(valid_until_dt.timestamp() * 1000)
    valid_until_iso = valid_until_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    public_host = _resolve_public_host(request, None, LAB_ACS_HOST)
    download_url = f"https://{public_host}:{LAB_ACS_PORT}/ft/v1/download/{file_id}"

    async with STATE.lock:
        STATE.ft_files[file_id] = {
            "fileId": file_id,
            "path": str(target_path),
            "sizeBytes": len(data),
            "sha256Hex": sha256_hex,
            "contentType": stored_ct,
            "fileName": file_name,
            "validUntilEpochMs": valid_until_ms,
        }

    accept = (request.headers.get("accept") or "").lower()
    if "application/vnd.gsma.rcs-ft-http+xml" in accept and "application/json" not in accept:
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<file xmlns="urn:gsma:params:xml:ns:rcs:rcs:fthttp">\n'
            '  <file-info type="file">\n'
            f"    <file-size>{len(data)}</file-size>\n"
            f"    <file-name>{xml_escape(file_name)}</file-name>\n"
            f"    <content-type>{xml_escape(stored_ct)}</content-type>\n"
            f'    <data url="{xml_escape(download_url)}" until="{valid_until_iso}"/>\n'
            "  </file-info>\n"
            "</file>\n"
        )
        return Response(
            content=xml,
            media_type="application/vnd.gsma.rcs-ft-http+xml; charset=utf-8",
            status_code=201,
            headers={"Location": download_url},
        )

    # Matches `io.lightrcs.transport.LabFtUploadResponse` verbatim
    return JSONResponse(
        status_code=201,
        headers={"Location": download_url},
        content={
            "fileId": file_id,
            "url": download_url,
            "downloadUrl": download_url,
            "sizeBytes": len(data),
            "sha256Hex": sha256_hex,
            "contentType": stored_ct,
            "fileName": file_name,
            "validUntilEpochMs": valid_until_ms,
            "validUntil": valid_until_iso,
        },
    )


@app.get("/ft/v1/download/{file_id}")
async def ft_download(file_id: str) -> FileResponse:
    if not SAFE_FILE_ID_RE.fullmatch(file_id):
        raise HTTPException(status_code=400, detail="Invalid fileId")
    async with STATE.lock:
        meta = STATE.ft_files.get(file_id)
    if not meta:
        raise HTTPException(status_code=404, detail="File not found")
    target = Path(meta["path"]).resolve()
    if target.parent != FT_STORAGE_DIR.resolve() or not target.is_file():
        raise HTTPException(status_code=404, detail="Stored file missing")
    return FileResponse(
        path=target,
        media_type=meta.get("contentType", "application/octet-stream"),
        headers={
            "X-Content-SHA256": meta["sha256Hex"],
            "X-RCS-File-Id": file_id,
        },
    )


# ---------------------------------------------------------------------------
# UnifiedPush Registration Proxy & Offline Mailbox Drain/Ack
# ---------------------------------------------------------------------------


class PushRegisterReq(BaseModel):
    impuSipUri: str | None = None
    sipUri: str | None = None
    sip_uri: str | None = None
    msisdnE164: str = ""
    pushEndpoint: str | None = None
    pushUrl: str | None = None
    hmacSecretBase64Url: str | None = None
    pushTickleSecretHex: str | None = None
    tickleVersion: int = 1
    pubKey: str | None = None
    authSecret: str | None = None


@app.post("/push/register")
async def register_push(req: PushRegisterReq) -> dict[str, Any]:
    raw_uri = req.impuSipUri or req.sipUri or req.sip_uri
    raw_url = req.pushEndpoint or req.pushUrl
    if not raw_uri or not raw_url:
        raise HTTPException(status_code=400, detail="impuSipUri and pushEndpoint are required")

    norm_uri = normalize_sip_uri(raw_uri)
    payload = req.model_dump(exclude_none=True)
    payload["impuSipUri"] = norm_uri
    payload["pushEndpoint"] = raw_url.strip()

    async with STATE.lock:
        STATE.push_targets[norm_uri] = {
            "impuSipUri": norm_uri,
            "pushEndpoint": raw_url.strip(),
            "registeredAtEpochMs": int(time.time() * 1000),
        }

    # Forward authoritative registration to push-relay
    relay_resp: dict[str, Any] = {}
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(f"{PUSH_RELAY_URL}/register", json=payload)
            if resp.status_code >= 400:
                raise HTTPException(
                    status_code=resp.status_code,
                    detail=f"push-relay rejected registration: {resp.text}",
                )
            relay_resp = resp.json()
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status_code=502, detail=f"push-relay unreachable at {PUSH_RELAY_URL}: {exc}"
        ) from exc

    return {
        "registered": True,
        "impuSipUri": norm_uri,
        "pushEndpoint": raw_url.strip(),
        "relay": relay_resp,
    }


@app.get("/mailbox/drain")
async def mailbox_drain(
    impu: str | None = Query(default=None),
    sip_uri: str | None = Query(default=None),
    ack: bool = Query(default=False),
) -> dict[str, Any]:
    """Matches `DirectSipMsrpTransport.drainPendingMailbox` (`?impu=...&ack=true`)."""
    raw_uri = impu or sip_uri
    if not raw_uri:
        raise HTTPException(status_code=400, detail="Query param 'impu' or 'sip_uri' is required")
    norm = normalize_sip_uri(raw_uri)
    items = await STATE.drain_mailbox(norm, ack=ack)
    return {
        "sipUri": norm,
        "count": len(items),
        "items": items,
    }


class MailboxAckReq(BaseModel):
    impuSipUri: str | None = None
    sipUri: str | None = None
    sip_uri: str | None = None
    itemIds: list[str] = Field(default_factory=list)
    item_ids: list[str] = Field(default_factory=list)
    messageIds: list[str] = Field(default_factory=list)


@app.post("/mailbox/ack")
async def mailbox_ack(req: MailboxAckReq) -> dict[str, Any]:
    raw_uri = req.impuSipUri or req.sipUri or req.sip_uri
    if not raw_uri:
        raise HTTPException(status_code=400, detail="sipUri is required")
    item_ids = set(req.itemIds) | set(req.item_ids)
    msg_ids = set(req.messageIds)
    acked, remaining = await STATE.ack_mailbox(raw_uri, item_ids, msg_ids)
    return {
        "sipUri": normalize_sip_uri(raw_uri),
        "acknowledged": acked,
        "remaining": remaining,
    }


@app.post("/internal/msilo-hook", status_code=202)
async def internal_msilo_hook(request: Request) -> PlainTextResponse:
    """Receives offline pager-mode SIP MESSAGE bodies mirrored from Kamailio `kamailio.cfg`."""
    raw_body = await request.body()
    sender = request.headers.get("x-rcs-from") or f"sip:unknown@{LAB_HOME_DOMAIN}"
    recipient = request.headers.get("x-rcs-to") or ""
    call_id = request.headers.get("x-rcs-call-id") or str(uuid.uuid4())
    contrib_id = request.headers.get("x-rcs-contribution-id") or call_id
    ct = request.headers.get("content-type") or "message/cpim"

    if not recipient:
        raise HTTPException(status_code=400, detail="Missing X-RCS-To header")

    targets = await STATE.route_msilo_hook(
        sender_uri=sender,
        recipient_uri=recipient,
        call_id=call_id,
        contribution_id=contrib_id,
        content_type=ct,
        raw_body=raw_body,
    )
    logger.info(
        "Buffered offline pager MESSAGE via msilo-hook for %s -> targets=%s (%d B)",
        recipient,
        targets,
        len(raw_body),
    )
    return PlainTextResponse("BUFFERED", status_code=202)
