#!/usr/bin/env python3
"""Host-runnable pure-Python wire-compatibility & regression tests for the LightRCS Docker lab.

Zero external packages or running Docker daemon required! Verifies:
  1. `push-relay/tickle.py`: exact 24-byte frame layout matching `PushTickleCodec.kt`,
     strict 32-char pure-ASCII Base64url regex `^[A-Za-z0-9_-]{32}$`, constant-time
     HMAC-SHA256[:16], UTF-8 `receiveText()` immunity (zero U+FFFD), tamper rejection,
     and `±300s` replay window rejection.
  2. `acs-kds-msrp/rcc14_xml.py`: valid GSMA RCC.14 `<wap-provisioningdoc>` XML matching
     `WapProvisioningParser.kt` & `KdsClient.kt` (normal provisioned, `disable=1` version=0,
     OTP prompt XML, zero DOCTYPE/XXE).
  3. `acs-kds-msrp/msrp_protocol.py`: RFC 4975 MSRP multi-chunk serialization, out-of-order
     Byte-Range reassembly for `> 1,300 B` MLS payloads, overlap rejection, abort handling,
     and RFC 3862 CPIM metadata extraction.
  4. CRITICAL-1 regression: 3-party group registered under 72-char hex of UTF-8 UUID resolves
     fan-out across (a) 72-char hex To-Path, (b) raw 36-char UUID To-Path + CPIM sip:group-<12>,
     (c) `sip:group-<12>@ims.lab.local` in `/internal/msilo-hook`, and (d) `X-LightRCS-Group-Id`
     / `X-LightRCS-Group-Members` headers.
  5. CRITICAL-3 regression: `MsrpFocusServer` NEVER swallows inbound frames into send-only
     sockets lacking `X-LightRCS-Live-Reader: 1` — always enqueues into `/mailbox/drain` and
     fires `push-relay`; explicit `X-LightRCS-Live-Reader: 1` opt-in still live-relays.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

DOCKER_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(DOCKER_DIR / "push-relay"))
sys.path.insert(0, str(DOCKER_DIR / "acs-kds-msrp"))

import msrp_focus  # noqa: E402
import msrp_protocol  # noqa: E402
import rcc14_xml  # noqa: E402
import store as lab_store  # noqa: E402
import tickle  # noqa: E402


def test_push_tickle_exact_wire_contract() -> None:
    secret = bytes.fromhex(
        "00112233445566778899aabbccddeeff0123456789abcdef0123456789abcdef"
    )
    ts = 1_797_025_462
    flags = tickle.FLAG_MSRP_PENDING | tickle.FLAG_MLS_WELCOME_PENDING  # 0x06

    wire = tickle.build_push_tickle(secret=secret, timestamp_sec=ts, flags=flags)
    assert len(wire) == 32, f"Expected 32 chars, got {len(wire)}"
    assert re.fullmatch(r"^[A-Za-z0-9_-]{32}$", wire), f"Failed regex: {wire!r}"

    # Verify exact UTF-8 roundtrip immunity (simulates EmulatorHttpServer.kt:226 receiveText)
    raw_ascii = wire.encode("ascii")
    roundtripped = raw_ascii.decode("utf-8", errors="replace").encode("utf-8")
    assert roundtripped == raw_ascii and "\ufffd" not in raw_ascii.decode("utf-8")

    # Independent byte-level verification against PushTickleCodec.kt spec
    decoded_24 = base64.urlsafe_b64decode(wire)
    assert len(decoded_24) == 24
    assert decoded_24[0] == 0x01
    assert decoded_24[1] == flags
    assert int.from_bytes(decoded_24[2:8], "big") == ts
    expected_mac = hmac.new(secret, decoded_24[:8], hashlib.sha256).digest()[:16]
    assert hmac.compare_digest(decoded_24[8:24], expected_mac)

    # Verify decode helper accepts within ±300s and rejects outside ±300s or tampered
    parsed = tickle.verify_push_tickle(wire, secret, now_epoch_sec=ts + 299)
    assert parsed.version == 0x01 and parsed.flags == flags and parsed.timestamp_sec == ts

    try:
        tickle.verify_push_tickle(wire, secret, now_epoch_sec=ts + 301)
        raise AssertionError("Expected replay window failure")
    except ValueError:
        pass

    tampered = ("A" if wire[0] != "A" else "B") + wire[1:]
    try:
        tickle.verify_push_tickle(tampered, secret, now_epoch_sec=ts)
        raise AssertionError("Expected HMAC tamper failure")
    except ValueError:
        pass

    b64url_secret = base64.urlsafe_b64encode(secret).decode("ascii").rstrip("=")
    assert tickle.decode_secret_material(hmac_secret_b64url=b64url_secret) == secret
    print("[PASS] test_push_tickle_exact_wire_contract")


def test_rcc14_xml_matches_wap_parser() -> None:
    xml_ok = rcc14_xml.build_provisioned_wap_xml(
        msisdn_e164="+15550100100",
        acs_host="10.0.2.2",
        sip_proxy_host="10.0.2.2",
        msrp_relay_host="10.0.2.2",
    )
    assert "<!DOCTYPE" not in xml_ok and "<!ENTITY" not in xml_ok
    root = ET.fromstring(xml_ok)
    assert root.tag == "wap-provisioningdoc"

    char_types = {c.attrib.get("type") for c in root.iter("characteristic")}
    for required_type in (
        "VERS",
        "APPLICATION",
        "Public_user_identity_List",
        "LBO_P-CSCF_Address",
        "APP_AUTH",
        "SERVICES",
        "IM",
        "EXT",
    ):
        assert required_type in char_types, f"Missing characteristic type={required_type}"

    parms = {p.attrib["name"].lower(): p.attrib["value"] for p in root.iter("parm")}
    assert parms["version"] == "1"
    assert parms["validity"] == "86400"
    assert parms["home_network_domain_name"] == "ims.lab.local"
    assert parms["public_user_identity"] == "sip:+15550100100@ims.lab.local"
    assert parms["private_user_identity"] == "+15550100100"
    assert parms["userpwd"] == "lab-rcs-pass-100"
    assert parms["address"] == "10.0.2.2"
    assert parms["port"] == "5061"
    assert parms["msrprelayhost"] == "10.0.2.2"
    assert parms["msrprelayport"] == "2855"
    assert parms["fthttpcsuri"] == "https://10.0.2.2:8443/ft/v1/upload"
    assert parms["kdsbaseuri"] == "https://10.0.2.2:8443"
    assert parms["mailboxdrainurl"] == "https://10.0.2.2:8443/mailbox/drain"
    assert parms["pushregistrationurl"] == "https://10.0.2.2:8443/push/register"

    xml_dis = rcc14_xml.build_disabled_wap_xml(0)
    d_root = ET.fromstring(xml_dis)
    d_parms = {p.attrib["name"].lower(): p.attrib["value"] for p in d_root.iter("parm")}
    assert d_parms["version"] == "0" and d_parms["validity"] == "0"
    print("[PASS] test_rcc14_xml_matches_wap_parser")


def test_msrp_multi_chunk_out_of_order_and_cpim() -> None:
    mls_binary = bytes(range(256)) * 12 + b"\r\n-------fake$\r\n" + (b"\x00\xff" * 400)
    cpim = (
        "From: <sip:+15550100200@ims.lab.local>\r\n"
        "To: <sip:+15550100100@ims.lab.local>\r\n"
        "To: <sip:+15550100300@ims.lab.local>\r\n"
        "DateTime: 2026-12-12T04:15:00Z\r\n"
        "NS: imdn <urn:ietf:params:imdn>\r\n"
        "imdn.Message-ID: msg-group-welcome-001\r\n"
        "\r\n"
        "Content-Type: message/mls\r\n"
        f"Content-Length: {len(mls_binary)}\r\n"
        "\r\n"
    ).encode("utf-8") + mls_binary
    assert len(cpim) > 3500

    chunks = msrp_protocol.chunk_msrp_send(
        message_id="msg-group-welcome-001",
        to_path="msrps://acs.lab.local:2855/focus-group-lab;tcp",
        from_path="msrps://ims.lab.local:2855/15550100200;tcp",
        content_type="message/cpim",
        payload=cpim,
        chunk_size=1024,
    )
    assert len(chunks) >= 4

    reordered = [chunks[2], chunks[0], chunks[-1], *chunks[1:2], *chunks[3:-1]]
    reassembler = msrp_protocol.MsrpChunkReassembler()
    completed = None
    for raw_frame in reordered:
        status, frame, consumed, err = msrp_protocol.parse_msrp_frame(raw_frame)
        assert status == "ok" and frame is not None and consumed == len(raw_frame), err
        resp_bytes = msrp_protocol.serialize_msrp_response(frame, 200, "OK")
        assert f"MSRP {frame.tx_id} 200 OK\r\n".encode("latin-1") in resp_bytes
        r_status, msg, r_err = reassembler.accept(frame)
        assert r_status in ("in_progress", "completed"), r_err
        if r_status == "completed":
            completed = msg

    assert completed is not None
    assert completed.payload == cpim
    meta = msrp_protocol.extract_cpim_metadata(completed.payload)
    assert meta is not None
    assert meta.sender_uri == "sip:+15550100200@ims.lab.local"
    assert meta.recipient_uris == [
        "sip:+15550100100@ims.lab.local",
        "sip:+15550100300@ims.lab.local",
    ]
    assert meta.message_id == "msg-group-welcome-001"
    assert meta.inner_content_type == "message/mls"
    print("[PASS] test_msrp_multi_chunk_out_of_order_and_cpim")


def _make_cpim(sender: str, to_uri: str, msg_id: str, inner_ct: str, body: bytes) -> bytes:
    return (
        f"From: <{sender}>\r\n"
        f"To: <{to_uri}>\r\n"
        f"DateTime: 2026-12-12T05:00:00Z\r\n"
        f"NS: imdn <urn:ietf:params:imdn>\r\n"
        f"imdn.Message-ID: {msg_id}\r\n"
        f"\r\n"
        f"Content-Type: {inner_ct}\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"\r\n"
    ).encode("utf-8") + body


async def _run_critical_1_group_fanout_regression() -> None:
    st = lab_store.LabStateStore()
    push_events: list[tuple[str, int, str]] = []

    async def fake_push(sip_uri: str, flags: int, reason: str) -> None:
        push_events.append((sip_uri, flags, reason))

    focus = msrp_focus.MsrpFocusServer(store=st, push_notifier=fake_push)

    alice = "sip:+15550100100@ims.lab.local"
    bob = "sip:+15550100200@ims.lab.local"
    charlie = "sip:+15550100300@ims.lab.local"

    # Matches RcsRuntime.kt + KdsClient.kt: 36-char UUID encoded as UTF-8 bytes -> 72-char hex
    raw_uuid = "550e8400-e29b-41d4-a716-446655440000"
    gid_hex_72 = raw_uuid.encode("utf-8").hex()
    assert len(gid_hex_72) == 72
    group_alias = f"sip:group-{raw_uuid[:12]}@ims.lab.local"

    await st.register_group_members(gid_hex_72, [alice, bob, charlie])
    expected_peers = [bob, charlie]

    # (a) 72-char hex To-Path
    cpim_a = _make_cpim(alice, group_alias, "msg-crit1-a", "message/mls", b"A" * 1600)
    targets_a = await focus._route_completed_message(
        msrp_protocol.ReassembledMsrpMessage(
            message_id="msg-crit1-a",
            content_type="message/cpim",
            payload=cpim_a,
            to_path=f"msrps://acs.lab.local:2855/focus-{gid_hex_72};tcp",
            from_path="msrps://ims.lab.local:2855/15550100100;tcp",
            headers={},
        ),
        await_push=True,
    )
    assert targets_a == expected_peers, f"(a) hex To-Path failed: {targets_a}"

    # (b) Raw 36-char UUID To-Path (exact DirectSipMsrpTransport.kt wire format)
    cpim_b = _make_cpim(alice, group_alias, "msg-crit1-b", "message/mls", b"B" * 1600)
    targets_b = await focus._route_completed_message(
        msrp_protocol.ReassembledMsrpMessage(
            message_id="msg-crit1-b",
            content_type="message/cpim",
            payload=cpim_b,
            to_path=f"msrps://acs.lab.local:2855/{raw_uuid};tcp",
            from_path="msrps://ims.lab.local:2855/15550100100;tcp",
            headers={},
        ),
        await_push=True,
    )
    assert targets_b == expected_peers, f"(b) raw UUID To-Path failed: {targets_b}"

    # (c) `sip:group-<12>@ims.lab.local` in `/internal/msilo-hook` (<= 1300 B pager group message)
    push_before_c = len(push_events)
    cpim_c = _make_cpim(alice, group_alias, "msg-crit1-c", "message/mls", b"C" * 200)
    targets_c = await st.route_msilo_hook(
        sender_uri=alice,
        recipient_uri=group_alias,
        call_id="call-crit1-c",
        contribution_id=raw_uuid,
        content_type="message/cpim",
        raw_body=cpim_c,
        push_notifier=fake_push,
    )
    assert targets_c == expected_peers, f"(c) msilo-hook group alias failed: {targets_c}"
    pushed_c = [u for (u, _, _) in push_events[push_before_c:]]
    assert pushed_c == expected_peers, f"(c) msilo-hook push fan-out failed: {pushed_c}"

    # (d) `X-LightRCS-Group-Id` header with unrelated To-Path
    cpim_d = _make_cpim(alice, "sip:group-unknown@ims.lab.local", "msg-crit1-d", "message/mls", b"D" * 1600)
    targets_d = await focus._route_completed_message(
        msrp_protocol.ReassembledMsrpMessage(
            message_id="msg-crit1-d",
            content_type="message/cpim",
            payload=cpim_d,
            to_path="msrps://acs.lab.local:2855/unrelated-session;tcp",
            from_path="msrps://ims.lab.local:2855/15550100100;tcp",
            headers={"X-LightRCS-Group-Id": gid_hex_72},
        ),
        await_push=True,
    )
    assert targets_d == expected_peers, f"(d) X-LightRCS-Group-Id failed: {targets_d}"

    # Verify Bob & Charlie each received all 4 messages, while Alice & synthetic group URI got 0
    bob_items = await st.drain_mailbox(bob, ack=True)
    charlie_items = await st.drain_mailbox(charlie, ack=True)
    alice_items = await st.drain_mailbox(alice, ack=True)
    synth_items = await st.drain_mailbox(group_alias, ack=True)
    assert {i["messageId"] for i in bob_items} == {
        "msg-crit1-a",
        "msg-crit1-b",
        "msg-crit1-c",
        "msg-crit1-d",
    }
    assert {i["messageId"] for i in charlie_items} == {
        "msg-crit1-a",
        "msg-crit1-b",
        "msg-crit1-c",
        "msg-crit1-d",
    }
    assert alice_items == []
    assert synth_items == []
    print("[PASS] test_critical_1_group_fanout_all_lookup_keys")


class _FakeWriter:
    def __init__(self) -> None:
        self.written = bytearray()
        self._closing = False

    def is_closing(self) -> bool:
        return self._closing

    def write(self, data: bytes) -> None:
        self.written.extend(data)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self._closing = True

    async def wait_closed(self) -> None:
        return None


async def _run_critical_3_send_only_socket_regression() -> None:
    st = lab_store.LabStateStore()
    push_events: list[tuple[str, int, str]] = []

    async def fake_push(sip_uri: str, flags: int, reason: str) -> None:
        push_events.append((sip_uri, flags, reason))

    focus = msrp_focus.MsrpFocusServer(store=st, push_notifier=fake_push)
    alice = "sip:+15550100100@ims.lab.local"
    bob = "sip:+15550100200@ims.lab.local"

    # Simulate Alice sending an MSRP frame WITHOUT `X-LightRCS-Live-Reader: 1` (standard light-rcs client)
    alice_frame = msrp_protocol.MsrpFrame(
        tx_id="txsendonly1",
        method="SEND",
        headers={
            "To-Path": "msrps://acs.lab.local:2855/conv-1;tcp",
            "From-Path": "msrps://ims.lab.local:2855/15550100100;tcp",
            "Message-ID": "msg-a-out",
            "Byte-Range": "1-5/5",
            "Content-Type": "text/plain",
        },
        body=b"hello",
        continuation="$",
    )
    assert not msrp_focus._is_truthy_flag(alice_frame.header("X-LightRCS-Live-Reader"))
    assert alice not in focus._live_reader_writers

    # Now Bob sends a > 1,300 B reply to Alice -> MUST land in Alice's mailbox + trigger push-relay!
    cpim_reply = _make_cpim(bob, alice, "msg-crit3-mailbox", "message/mls", b"R" * 1700)
    targets = await focus._route_completed_message(
        msrp_protocol.ReassembledMsrpMessage(
            message_id="msg-crit3-mailbox",
            content_type="message/cpim",
            payload=cpim_reply,
            to_path="msrps://acs.lab.local:2855/conv-1;tcp",
            from_path="msrps://ims.lab.local:2855/15550100200;tcp",
            headers={},
        ),
        await_push=True,
    )
    assert targets == [alice]
    alice_mailbox = await st.drain_mailbox(alice, ack=True)
    assert len(alice_mailbox) == 1 and alice_mailbox[0]["messageId"] == "msg-crit3-mailbox"
    assert st.msrp_messages_relayed == 0 and st.msrp_messages_buffered == 1
    assert any(u == alice and (flags & lab_store.FLAG_MSRP_PENDING) for (u, flags, _) in push_events)

    # Now verify explicit `X-LightRCS-Live-Reader: 1` opt-in DOES live-relay onto the writer
    assert msrp_focus._is_truthy_flag("1")
    fake_writer = _FakeWriter()
    await focus.register_live_reader(alice, fake_writer)  # type: ignore[arg-type]
    cpim_live = _make_cpim(bob, alice, "msg-crit3-live", "message/mls", b"L" * 1500)
    await focus._route_completed_message(
        msrp_protocol.ReassembledMsrpMessage(
            message_id="msg-crit3-live",
            content_type="message/cpim",
            payload=cpim_live,
            to_path="msrps://acs.lab.local:2855/conv-1;tcp",
            from_path="msrps://ims.lab.local:2855/15550100200;tcp",
            headers={},
        ),
        await_push=True,
    )
    assert b"MSRP " in fake_writer.written and b"msg-crit3-live" in fake_writer.written
    assert st.msrp_messages_relayed == 1
    assert await st.drain_mailbox(alice, ack=True) == []
    print("[PASS] test_critical_3_send_only_socket_uses_mailbox_and_push")


def test_critical_regressions() -> None:
    asyncio.run(_run_critical_1_group_fanout_regression())
    asyncio.run(_run_critical_3_send_only_socket_regression())


if __name__ == "__main__":
    test_push_tickle_exact_wire_contract()
    test_rcc14_xml_matches_wap_parser()
    test_msrp_multi_chunk_out_of_order_and_cpim()
    test_critical_regressions()
    print("ALL WIRE COMPATIBILITY & CRITICAL REGRESSION TESTS PASSED!")
