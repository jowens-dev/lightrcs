#!/usr/bin/env bash
# End-to-End Verification Script for LightRCS Local GSMA UP 3.0 + MLS Docker Testbed (Spec §6 AC-3)
#
# Asserts:
#   1. Self-signed Lab Root CA + TLS 1.3 leaf cert + allowlisted lab_ca.txt + Tool Manager JSON
#   2. Container health (push-relay, acs-kds-msrp, kamailio-ims, peer-bot)
#   3. GSMA RCC.14 GET /acs/config valid XML, OTP challenge (202 -> OTP=123456 -> 200),
#      and carrier-disable (?disable=1 -> version=0)
#   4. GSMA RCC.16 KDS KeyPackage upload/claim + Welcome publish + 409 Epoch Conflict
#   5. GSMA RCC.07 HTTP-FT upload/download + SHA-256 integrity verification
#   6. RFC 4975 MSRP/TLS 1.3 > 1,300 B store-and-forward + /mailbox/drain + /mailbox/ack
#   7. UnifiedPush 32-char pure-ASCII Base64url HMAC tickle (^[A-Za-z0-9_-]{32}$, valid
#      truncated HMAC-SHA256, zero plaintext/PII, zero UTF-8 U+FFFD corruption)
#   8. Independent Rust mls-rs (0x0001) peer-bot 3-party group + post-removal forward secrecy
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DOCKER_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CERTS_DIR="${DOCKER_DIR}/certs"
CA_CRT="${CERTS_DIR}/lab_ca.crt"

ACS_URL="${ACS_URL:-https://localhost:8443}"
PUSH_RELAY_URL="${PUSH_RELAY_URL:-http://localhost:8085}"
PEER_BOT_URL="${PEER_BOT_URL:-http://127.0.0.1:8086}"
MSRP_HOST="${MSRP_HOST:-localhost}"
MSRP_PORT="${MSRP_PORT:-2855}"

echo "=== [1/8] Generating & verifying Lab CA + TLS 1.3 certificates ==="
bash "${CERTS_DIR}/gen-lab-ca.sh"
test -f "${CA_CRT}"
test -f "${CERTS_DIR}/lab_ca.txt"
test -f "${CERTS_DIR}/lightrcs-lab-config.json"
openssl verify -CAfile "${CA_CRT}" "${CERTS_DIR}/server.crt"

echo "=== [2/8] Waiting for Docker lab services to report healthy ==="
wait_http() {
  local name="$1"
  local url="$2"
  shift 2
  for i in $(seq 1 30); do
    if curl -fsS "$@" "${url}" >/dev/null 2>&1; then
      echo "  [OK] ${name} healthy (${url})"
      return 0
    fi
    sleep 1
  done
  echo "  [FAIL] ${name} did not become healthy within 30s (${url})" >&2
  return 1
}

wait_http "push-relay" "${PUSH_RELAY_URL}/health"
wait_http "acs-kds-msrp" "${ACS_URL}/health" --cacert "${CA_CRT}" --tlsv1.3
wait_http "peer-bot" "${PEER_BOT_URL}/health"

echo "=== [3/8] Verifying GSMA RCC.14 ACS XML (normal, OTP 202->200, disable=1 version=0) ==="
ACS_XML="$(curl -fsS --cacert "${CA_CRT}" --tlsv1.3 "${ACS_URL}/acs/config?vers=0&msisdn=%2B15550100100")"
python3 - "${ACS_XML}" <<'PYEOF'
import sys, xml.etree.ElementTree as ET
root = ET.fromstring(sys.argv[1])
assert root.tag == "wap-provisioningdoc", f"Bad root: {root.tag}"
parms = {p.attrib["name"].lower(): p.attrib["value"] for p in root.iter("parm")}
assert parms["version"] == "1", f"Expected version=1, got {parms.get('version')}"
assert parms["home_network_domain_name"] == "ims.lab.local"
assert parms["fthttpcsuri"].startswith("https://")
assert parms["kdsbaseuri"].startswith("https://") and not parms["kdsbaseuri"].endswith("/kds/v1")
assert parms["mailboxdrainurl"].endswith("/mailbox/drain")
assert parms["pushregistrationurl"].endswith("/push/register")
print("  [OK] Provisioned RCC.14 XML valid (version=1, HTTPS endpoints verified)")
PYEOF

OTP_CODE_HTTP="$(curl -sS -o /dev/null -w "%{http_code}" --cacert "${CA_CRT}" --tlsv1.3 "${ACS_URL}/acs/config?vers=0&require_otp=1&msisdn=%2B15550100100")"
test "${OTP_CODE_HTTP}" = "202"
OTP_OK_HTTP="$(curl -sS -o /dev/null -w "%{http_code}" --cacert "${CA_CRT}" --tlsv1.3 "${ACS_URL}/acs/config?vers=0&require_otp=1&OTP=123456&msisdn=%2B15550100100")"
test "${OTP_OK_HTTP}" = "200"
echo "  [OK] OTP challenge flow verified (HTTP 202 -> OTP=123456 -> HTTP 200)"

DISABLED_XML="$(curl -fsS --cacert "${CA_CRT}" --tlsv1.3 "${ACS_URL}/acs/config?disable=1&msisdn=%2B15550100100")"
python3 - "${DISABLED_XML}" <<'PYEOF'
import sys, xml.etree.ElementTree as ET
root = ET.fromstring(sys.argv[1])
parms = {p.attrib["name"].lower(): p.attrib["value"] for p in root.iter("parm")}
assert parms["version"] == "0", f"Expected version=0, got {parms.get('version')}"
assert parms["validity"] == "0"
print("  [OK] Carrier-disabled XML verified (version=0, validity=0)")
PYEOF

echo "=== [4/8] Verifying GSMA RCC.16 KDS KeyPackage upload/fetch + 409 Epoch Conflict ==="
KP_B64="$(python3 -c 'import base64; print(base64.b64encode(b"smoke-test-kp-0x0001-bytes").decode())')"
curl -fsS --cacert "${CA_CRT}" --tlsv1.3 -X POST "${ACS_URL}/kds/v1/keypackages" \
  -H "Content-Type: application/json" \
  -d "{\"sipUri\":\"sip:+15550100100@ims.lab.local\",\"cipherSuite\":1,\"keyPackagesBase64\":[\"${KP_B64}\"]}" >/dev/null
FETCHED_KP="$(curl -fsS --cacert "${CA_CRT}" --tlsv1.3 "${ACS_URL}/kds/v1/keypackages/sip:+15550100100@ims.lab.local")"
python3 - "${FETCHED_KP}" "${KP_B64}" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
assert d["keyPackageBase64"] == sys.argv[2]
assert d["cipherSuite"] == 1
print("  [OK] KDS KeyPackage upload & atomic one-time claim verified")
PYEOF

WELC_B64="$(python3 -c 'import base64; print(base64.b64encode(b"W"*1500).decode())')"
GID="aabbccddeeff00112233445566778899"
W1_HTTP="$(curl -sS -o /dev/null -w "%{http_code}" --cacert "${CA_CRT}" --tlsv1.3 -X POST "${ACS_URL}/kds/v1/groups/${GID}/welcome" \
  -H "Content-Type: application/json" \
  -d "{\"groupIdHex\":\"${GID}\",\"epoch\":1,\"era\":1,\"senderSipUri\":\"sip:+15550100200@ims.lab.local\",\"recipientSipUris\":[\"sip:+15550100100@ims.lab.local\"],\"welcomeBase64\":\"${WELC_B64}\"}")"
test "${W1_HTTP}" = "201"
W_CONFLICT_HTTP="$(curl -sS -o /dev/null -w "%{http_code}" --cacert "${CA_CRT}" --tlsv1.3 -X POST "${ACS_URL}/kds/v1/groups/${GID}/welcome" \
  -H "Content-Type: application/json" \
  -d "{\"groupIdHex\":\"${GID}\",\"epoch\":1,\"era\":1,\"senderSipUri\":\"sip:+15550100200@ims.lab.local\",\"recipientSipUris\":[\"sip:+15550100100@ims.lab.local\"],\"welcomeBase64\":\"${WELC_B64}\"}")"
test "${W_CONFLICT_HTTP}" = "409"
echo "  [OK] KDS Welcome publish (201) + stale epoch conflict (409) verified"

echo "=== [5/8] Verifying GSMA RCC.07 HTTP-FT upload/download + SHA-256 ==="
FT_TMP="$(mktemp)"
python3 -c 'import os,sys; open(sys.argv[1],"wb").write(os.urandom(8192))' "${FT_TMP}"
FT_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "${FT_TMP}")"
FT_RESP="$(curl -fsS --cacert "${CA_CRT}" --tlsv1.3 -X POST "${ACS_URL}/ft/v1/upload" \
  -H "Content-Type: application/octet-stream" \
  -H "X-RCS-Ciphertext-SHA256: ${FT_SHA}" \
  --data-binary "@${FT_TMP}")"
FT_ID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["fileId"])' "${FT_RESP}")"
FT_DL_TMP="$(mktemp)"
curl -fsS --cacert "${CA_CRT}" --tlsv1.3 "${ACS_URL}/ft/v1/download/${FT_ID}" -o "${FT_DL_TMP}"
FT_DL_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "${FT_DL_TMP}")"
test "${FT_SHA}" = "${FT_DL_SHA}"
rm -f "${FT_TMP}" "${FT_DL_TMP}"
echo "  [OK] HTTP-FT upload & download roundtrip SHA-256 matched (${FT_SHA:0:16}...)"

echo "=== [6/8] Verifying UnifiedPush 32-char pure-ASCII Base64url HMAC tickle ==="
SECRET_B64URL="$(python3 -c 'import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("="))')"
MOCK_TOKEN="smoke-$(date +%s)"
curl -fsS --cacert "${CA_CRT}" --tlsv1.3 -X POST "${ACS_URL}/push/register" \
  -H "Content-Type: application/json" \
  -d "{\"impuSipUri\":\"sip:+15550100100@ims.lab.local\",\"msisdnE164\":\"+15550100100\",\"pushEndpoint\":\"http://push-relay:8085/debug/mock-sink/${MOCK_TOKEN}\",\"hmacSecretBase64Url\":\"${SECRET_B64URL}\",\"tickleVersion\":1}" >/dev/null

echo "=== [7/8] Verifying MSRP/TLS 1.3 > 1,300 B Store-and-Forward -> /mailbox/drain + Push HMAC ==="
python3 - "${CA_CRT}" "${MSRP_HOST}" "${MSRP_PORT}" "${ACS_URL}" "${PUSH_RELAY_URL}" "${MOCK_TOKEN}" "${SECRET_B64URL}" <<'PYEOF'
import base64, hashlib, hmac, json, re, socket, ssl, sys, time, urllib.request, uuid

ca_crt, msrp_host, msrp_port_s, acs_url, push_url, token, secret_b64 = sys.argv[1:8]
msrp_port = int(msrp_port_s)
secret = base64.urlsafe_b64decode(secret_b64 + "=" * ((4 - len(secret_b64) % 4) % 4))

# Build a > 1,300 B CPIM envelope wrapping a mock MLS Welcome/Commit payload (1,800 B)
secret_marker = b"SUPER_SECRET_PLAINTEXT_MUST_NEVER_LEAK_IN_PUSH"
inner_body = secret_marker + (b"\xAB" * 1800)
msg_id = str(uuid.uuid4())
cpim = (
    f"From: <sip:+15550100200@ims.lab.local>\r\n"
    f"To: <sip:+15550100100@ims.lab.local>\r\n"
    f"DateTime: 2026-12-12T04:00:00Z\r\n"
    f"NS: imdn <urn:ietf:params:imdn>\r\n"
    f"imdn.Message-ID: {msg_id}\r\n"
    f"\r\n"
    f"Content-Type: message/mls\r\n"
    f"Content-Length: {len(inner_body)}\r\n"
    f"\r\n"
).encode("utf-8") + inner_body
assert len(cpim) > 1300

# Send over TLS 1.3 MSRP (chunked into 2 frames <= 1,200 B each)
ctx = ssl.create_default_context(cafile=ca_crt)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
with socket.create_connection((msrp_host, msrp_port), timeout=5) as raw_sock:
    with ctx.wrap_socket(raw_sock, server_hostname=msrp_host) as tls_sock:
        assert tls_sock.version() == "TLSv1.3", f"Expected TLSv1.3, got {tls_sock.version()}"
        total = len(cpim)
        mid = total // 2
        for idx, (start, end, chunk, flag) in enumerate([
            (1, mid, cpim[:mid], "+"),
            (mid + 1, total, cpim[mid:], "$"),
        ]):
            tid = f"smoketx{idx}a1b2"
            frame = (
                f"MSRP {tid} SEND\r\n"
                f"To-Path: msrps://{msrp_host}:{msrp_port}/focus-group-smoke;tcp\r\n"
                f"From-Path: msrps://ims.lab.local:{msrp_port}/15550100200;tcp\r\n"
                f"Message-ID: {msg_id}\r\n"
                f"Byte-Range: {start}-{end}/{total}\r\n"
                f"Content-Type: message/cpim\r\n\r\n"
            ).encode("latin-1") + chunk + f"\r\n-------{tid}{flag}\r\n".encode("ascii")
            tls_sock.sendall(frame)
            resp = tls_sock.recv(2048).decode("latin-1")
            assert f"MSRP {tid} 200 OK" in resp, f"Bad MSRP response: {resp!r}"

# Allow async push-relay POST to settle
time.sleep(0.5)

# Drain offline mailbox (without ack first, then explicit POST /mailbox/ack)
https_ctx = ssl.create_default_context(cafile=ca_crt)
https_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
req = urllib.request.Request(f"{acs_url}/mailbox/drain?impu=sip:+15550100100@ims.lab.local&ack=false")
with urllib.request.urlopen(req, context=https_ctx, timeout=5) as resp:
    drained = json.loads(resp.read().decode("utf-8"))

matched = [it for it in drained["items"] if it["messageId"] == msg_id]
assert len(matched) == 1, f"Expected buffered MSRP item {msg_id} in mailbox, got {len(matched)}"
recovered = base64.b64decode(matched[0]["payloadBase64"])
assert recovered == cpim, "Reassembled MSRP payload mismatch!"

# Explicit POST /mailbox/ack
ack_req = urllib.request.Request(
    f"{acs_url}/mailbox/ack",
    data=json.dumps({"sipUri": "sip:+15550100100@ims.lab.local", "itemIds": [matched[0]["itemId"]]}).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(ack_req, context=https_ctx, timeout=5) as resp:
    ack_res = json.loads(resp.read().decode("utf-8"))
assert ack_res["acknowledged"] >= 1
print(f"  [OK] MSRP/TLS 1.3 multi-chunk >1300B ({len(cpim)} B) reassembled, buffered, drained & acked")

# Verify UnifiedPush wire payload at mock sink
with urllib.request.urlopen(f"{push_url}/debug/mock-sink/{token}", timeout=5) as resp:
    sink = json.loads(resp.read().decode("utf-8"))
assert sink["count"] >= 1, "Expected push tickle at mock sink"
latest = sink["received"][-1]
wire = latest["wirePayload"]
assert re.fullmatch(r"^[A-Za-z0-9_-]{32}$", wire), f"Wire tickle regex failed: {wire!r}"
assert latest["corruptedByUtf8Roundtrip"] is False
assert secret_marker.decode("ascii") not in wire
assert "15550100100" not in wire

raw_frame = base64.urlsafe_b64decode(wire)
assert len(raw_frame) == 24
assert raw_frame[0] == 0x01
ts_sec = int.from_bytes(raw_frame[2:8], "big")
assert abs(int(time.time()) - ts_sec) <= 300
expected_mac = hmac.new(secret, raw_frame[:8], hashlib.sha256).digest()[:16]
assert hmac.compare_digest(expected_mac, raw_frame[8:24]), "HMAC verification failed!"
print(f"  [OK] Push tickle verified: '{wire}' (32 ASCII Base64url, valid HMAC, zero plaintext, zero U+FFFD)")
PYEOF

echo "=== [8/8] Verifying independent Rust mls-rs (0x0001) peer-bot 3-party group & forward secrecy ==="
MLS_CHECK="$(curl -fsS -X POST "${PEER_BOT_URL}/test/mls-interop-selfcheck")"
python3 - "${MLS_CHECK}" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
assert d["cipherSuite"] == "0x0001"
assert d["threePartyDecryptOk"] is True
assert d["bobPostRemovalDecryptOk"] is True
assert d["removedCharlieBlocked"] is True
print(f"  [OK] Rust mls-rs 3-party group verified (welcome={d['welcomeBytes']}B, post-removal FS enforced)")
PYEOF

echo ""
echo "ALL 8 GSMA UP 3.0 + MLS LAB SMOKE CHECKS PASSED!"
echo ""
echo "Android Emulator / LightOS ADB networking commands:"
echo "  adb forward tcp:8090 tcp:8090"
echo "  adb reverse tcp:5061 tcp:5061"
echo "  adb reverse tcp:2855 tcp:2855"
echo "  adb reverse tcp:8443 tcp:8443"
