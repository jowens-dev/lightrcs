"""Asyncio TLS 1.3 RFC 4975 MSRP Session-Mode Focus & Store-and-Forward Server (2855/tcp).

Responsibilities:
  - Terminates TLS 1.3 (`ssl.TLSVersion.TLSv1_3`) MSRP connections on port 2855.
  - Parses chunked RFC 4975 `MSRP <txId> SEND` frames (e.g. `> 1,300 B` MLS Welcomes,
    Commits, large 1:1 / 3-party group messages) and replies with `MSRP <txId> 200 OK`.
  - Reassembles multi-chunk Byte-Range transfers cleanly.
  - Resolves group membership across ALL indexed lookup keys (`X-LightRCS-Group-Id`,
    `X-LightRCS-Group-Members`, `To-Path` session token in hex or UTF-8 UUID form, and
    CPIM `To:` `sip:group-*` aliases), stripping synthetic `sip:group-*` placeholders only
    AFTER expansion and excluding the sender.
  - **Send-Only Socket Safety (CRITICAL-3):** Only live-relays over an active MSRP/TLS
    socket when the peer explicitly opted in via `X-LightRCS-Live-Reader: 1`. Standard
    ephemeral/send-only sockets (such as `light-rcs`'s `MsrpTlsSession`) NEVER swallow
    inbound messages — their frames are ALWAYS buffered in `/mailbox/drain` and trigger
    `push-relay` (`flags=0x02` / `0x06`).
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import ssl
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

from msrp_protocol import (
    MsrpChunkReassembler,
    ReassembledMsrpMessage,
    chunk_msrp_send,
    extract_cpim_metadata,
    parse_msrp_frame,
    serialize_msrp_response,
)
from store import (
    FLAG_MLS_WELCOME_PENDING,
    FLAG_MSRP_PENDING,
    LAB_HOME_DOMAIN,
    LabStateStore,
    is_synthetic_group_uri,
    normalize_sip_uri,
)

logger = logging.getLogger("acs-kds-msrp.msrp")

_MSRP_SESSION_RE = re.compile(r"msrps?://[^/]+/([^;\s]+)", re.IGNORECASE)
_E164_RE = re.compile(r"(\+?[0-9]{7,15})")


def _extract_msrp_session_token(path: str) -> str:
    m = _MSRP_SESSION_RE.search(path or "")
    return m.group(1).strip() if m else ""


def _infer_sip_uri_from_msrp_path(path: str) -> str | None:
    token = _extract_msrp_session_token(path)
    if not token:
        return None
    if token.startswith("sip:") or "@" in token:
        return normalize_sip_uri(token)
    if token.startswith("focus-") or token.startswith("group-"):
        return None
    m = _E164_RE.fullmatch(token)
    if m:
        digits = m.group(1)
        if not digits.startswith("+"):
            digits = "+" + digits
        return normalize_sip_uri(f"sip:{digits}@{LAB_HOME_DOMAIN}")
    return None


def _get_header_ci(headers: dict[str, str], name: str) -> str | None:
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v
    return None


def _is_truthy_flag(val: str | None) -> bool:
    return bool(val and val.strip().lower() in ("1", "true", "yes"))


class MsrpFocusServer:
    """RFC 4975 MSRP/TLS 1.3 Focus & Offline Store-and-Forward router."""

    def __init__(
        self,
        store: LabStateStore,
        host: str = "0.0.0.0",
        port: int = 2855,
        certfile: str = "/certs/server-fullchain.crt",
        keyfile: str = "/certs/server.key",
        push_notifier: Callable[[str, int, str], Awaitable[Any]] | None = None,
    ) -> None:
        self.store = store
        self.host = host
        self.port = port
        self.certfile = certfile
        self.keyfile = keyfile
        self._push_notifier = push_notifier
        self._server: asyncio.AbstractServer | None = None
        # Live-reader MSRP/TLS peer writers ONLY for clients sending `X-LightRCS-Live-Reader: 1`
        self._live_reader_writers: dict[str, asyncio.StreamWriter] = {}
        self._writers_lock = asyncio.Lock()

    def build_tls13_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=self.certfile, keyfile=self.keyfile)
        return ctx

    async def start(self) -> None:
        ssl_ctx = self.build_tls13_context()
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.host,
            port=self.port,
            ssl=ssl_ctx,
        )
        logger.info("MSRP/TLS 1.3 Focus listening on %s:%d", self.host, self.port)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def register_live_reader(self, sip_uri: str, writer: asyncio.StreamWriter) -> None:
        """Explicitly opts a socket into unsolicited live MSRP SEND fan-out."""
        norm = normalize_sip_uri(sip_uri)
        if not norm:
            return
        async with self._writers_lock:
            self._live_reader_writers[norm] = writer

    async def unregister_live_reader(
        self, sip_uri: str | None, writer: asyncio.StreamWriter
    ) -> None:
        if not sip_uri:
            return
        norm = normalize_sip_uri(sip_uri)
        async with self._writers_lock:
            if self._live_reader_writers.get(norm) is writer:
                self._live_reader_writers.pop(norm, None)

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername")
        logger.info("MSRP/TLS client connected from %s", peer)
        reassembler = MsrpChunkReassembler()
        buf = bytearray()
        bound_sender_uri: str | None = None
        registered_live_reader_uri: str | None = None

        try:
            while True:
                try:
                    data = await asyncio.wait_for(reader.read(65536), timeout=120.0)
                except asyncio.TimeoutError:
                    break
                if not data:
                    break
                buf.extend(data)

                while buf:
                    status, frame, consumed, reason = parse_msrp_frame(bytes(buf))
                    if status == "incomplete":
                        break
                    if status == "malformed" or frame is None:
                        logger.warning("Malformed MSRP frame from %s: %s", peer, reason)
                        return
                    del buf[:consumed]

                    explicit_from = frame.header("X-LightRCS-SIP-URI") or _infer_sip_uri_from_msrp_path(
                        frame.header("From-Path") or ""
                    )
                    if explicit_from and bound_sender_uri is None:
                        bound_sender_uri = explicit_from

                    # CRITICAL-3: ONLY opt into live socket relay when client explicitly sends
                    # `X-LightRCS-Live-Reader: 1`; send-only sockets (like light-rcs) always use mailbox+push!
                    if (
                        registered_live_reader_uri is None
                        and explicit_from
                        and _is_truthy_flag(frame.header("X-LightRCS-Live-Reader"))
                    ):
                        registered_live_reader_uri = explicit_from
                        await self.register_live_reader(registered_live_reader_uri, writer)

                    if frame.status_code is not None:
                        continue

                    method = (frame.method or "").upper()
                    if method == "AUTH":
                        writer.write(serialize_msrp_response(frame, 200, "OK"))
                        await writer.drain()
                        continue

                    if method != "SEND":
                        writer.write(serialize_msrp_response(frame, 501, "Not Implemented"))
                        await writer.drain()
                        continue

                    r_status, completed, r_reason = reassembler.accept(frame)
                    if r_status == "rejected":
                        logger.warning("MSRP chunk rejected (%s): %s", frame.tx_id, r_reason)
                        writer.write(serialize_msrp_response(frame, 400, "Bad Request"))
                        await writer.drain()
                        continue

                    writer.write(serialize_msrp_response(frame, 200, "OK"))
                    await writer.drain()

                    if r_status == "completed" and completed is not None:
                        await self._route_completed_message(completed, bound_sender_uri)
        except Exception as exc:  # noqa: BLE001
            logger.warning("MSRP/TLS connection error from %s: %s", peer, exc)
        finally:
            await self.unregister_live_reader(registered_live_reader_uri, writer)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass
            logger.info("MSRP/TLS client disconnected: %s", peer)

    async def _route_completed_message(
        self,
        msg: ReassembledMsrpMessage,
        bound_sender_uri: str | None = None,
        *,
        await_push: bool = False,
    ) -> list[str]:
        """Routes a reassembled MSRP message to live-opted-in readers or `/mailbox/drain` + `push-relay`."""
        cpim = (
            extract_cpim_metadata(msg.payload)
            if msg.content_type.split(";", 1)[0].strip().lower() == "message/cpim"
            else None
        )
        session_token = _extract_msrp_session_token(msg.to_path)
        hdr_group_id = _get_header_ci(msg.headers, "X-LightRCS-Group-Id")
        hdr_contrib_id = _get_header_ci(msg.headers, "X-LightRCS-Contribution-ID")
        contribution_id = hdr_contrib_id or hdr_group_id or session_token or msg.message_id

        sender = (
            (cpim.sender_uri if cpim else None)
            or _get_header_ci(msg.headers, "X-LightRCS-SIP-URI")
            or bound_sender_uri
            or _infer_sip_uri_from_msrp_path(msg.from_path)
            or f"sip:unknown@{LAB_HOME_DOMAIN}"
        )
        sender_norm = normalize_sip_uri(sender)

        # Gather ALL explicit recipient candidates AND group lookup candidates BEFORE stripping placeholders
        raw_recipients: list[str] = []
        group_candidates: list[str] = []

        if session_token:
            group_candidates.append(session_token)
            if session_token.lower().startswith("focus-"):
                group_candidates.append(session_token[6:])
        if hdr_group_id:
            group_candidates.append(hdr_group_id)
        if hdr_contrib_id:
            group_candidates.append(hdr_contrib_id)

        if cpim and cpim.recipient_uris:
            for u in cpim.recipient_uris:
                raw_recipients.append(u)
                group_candidates.append(u)

        hdr_recip = _get_header_ci(msg.headers, "X-LightRCS-Recipient")
        if hdr_recip:
            for item in hdr_recip.split(","):
                if item.strip():
                    raw_recipients.append(item.strip())
                    group_candidates.append(item.strip())

        hdr_group_members = _get_header_ci(msg.headers, "X-LightRCS-Group-Members")
        if hdr_group_members:
            for item in hdr_group_members.split(","):
                if item.strip():
                    raw_recipients.append(item.strip())

        # CRITICAL-1: Resolve indexed group members across hex, UTF-8 UUID, focus-*, and sip:group-* keys
        resolved_group_members = await self.store.resolve_group_members(group_candidates)
        if resolved_group_members:
            raw_recipients.extend(sorted(resolved_group_members))

        if not raw_recipients:
            inferred_to = _infer_sip_uri_from_msrp_path(msg.to_path)
            if inferred_to:
                raw_recipients.append(inferred_to)

        # Strip synthetic `sip:group-*` / `sip:focus*` placeholders ONLY AFTER member resolution
        dedup_targets: list[str] = []
        seen: set[str] = set()
        for r in raw_recipients:
            nr = normalize_sip_uri(r)
            if not nr or nr == sender_norm or nr in seen:
                continue
            if is_synthetic_group_uri(nr):
                continue
            seen.add(nr)
            dedup_targets.append(nr)

        is_group = (
            len(dedup_targets) > 1
            or bool(resolved_group_members)
            or bool(hdr_group_id)
            or bool(hdr_group_members)
            or is_synthetic_group_uri(session_token)
            or any(is_synthetic_group_uri(r) for r in (cpim.recipient_uris if cpim else []))
        )
        effective_msg_id = (cpim.message_id if cpim and cpim.message_id else None) or msg.message_id
        inner_ct = (cpim.inner_content_type or "").lower() if cpim else msg.content_type.lower()
        push_flags = FLAG_MSRP_PENDING | (
            FLAG_MLS_WELCOME_PENDING if "mls" in inner_ct else 0
        )

        logger.info(
            "MSRP/TLS Focus routing msg=%s (%d B, group=%s) from=%s -> %s",
            effective_msg_id,
            len(msg.payload),
            is_group,
            sender_norm,
            dedup_targets,
        )

        notifier = self._push_notifier or self.store.notify_push_relay
        for target_uri in dedup_targets:
            delivered_live = await self._try_relay_live(
                target_uri=target_uri,
                message_id=effective_msg_id,
                content_type=msg.content_type,
                payload=msg.payload,
                contribution_id=contribution_id,
            )
            if delivered_live:
                async with self.store.lock:
                    self.store.msrp_messages_relayed += 1
            else:
                await self.store.enqueue_mailbox(
                    recipient_sip_uri=target_uri,
                    message_id=effective_msg_id,
                    contribution_id=contribution_id,
                    sender_sip_uri=sender_norm,
                    recipient_uris=dedup_targets,
                    is_group=is_group,
                    content_type=msg.content_type,
                    raw_payload=msg.payload,
                    transport_mode="msrp",
                )
                coro = notifier(target_uri, push_flags, "msrp-offline-store-and-forward")
                if await_push:
                    await coro
                else:
                    asyncio.create_task(coro)

        return dedup_targets

    async def _try_relay_live(
        self,
        target_uri: str,
        message_id: str,
        content_type: str,
        payload: bytes,
        contribution_id: str,
    ) -> bool:
        """Only relays live to sockets that explicitly opted in via `X-LightRCS-Live-Reader: 1`."""
        async with self._writers_lock:
            writer = self._live_reader_writers.get(target_uri)
        if writer is None or writer.is_closing():
            return False

        acs_host = os.environ.get("LAB_ACS_HOST", "acs.lab.local")
        chunks = chunk_msrp_send(
            message_id=message_id or str(uuid.uuid4()),
            to_path=f"msrps://{LAB_HOME_DOMAIN}:{self.port}/{target_uri};tcp",
            from_path=f"msrps://{acs_host}:{self.port}/focus-{contribution_id};tcp",
            content_type=content_type,
            payload=payload,
        )
        try:
            for chunk in chunks:
                writer.write(chunk)
            await writer.drain()
            return True
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "Live MSRP relay to %s failed; falling back to mailbox: %s", target_uri, exc
            )
            await self.unregister_live_reader(target_uri, writer)
            return False
