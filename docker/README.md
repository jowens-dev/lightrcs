# LightRCS Local GSMA UP 3.0 + RFC 9420 MLS Docker Testbed

Complete, self-contained local GSMA Universal Profile 3.0 (`RCC.14` ACS, `RCC.07` SIP/TLS + MSRP/TLS + HTTP-FT, `RCC.16` MLS KDS) and UnifiedPush testbed for developing and verifying `light-rcs` with zero carrier dependencies.

## Services & Ports

| Service | Stack / Image | Host Ports | Role |
|---|---|---|---|
| `kamailio-ims` | `ghcr.io/kamailio/kamailio-ci:5.8.4-alpine` *(overridable via `KAMAILIO_IMAGE`; native multi-arch Alpine 3.21 fallback in `kamailio/Dockerfile.fallback`)* | `5061/tcp` (SIP/TLS 1.3) | SIP Registrar + MD5 Digest auth (`ims.lab.local`), pager-mode SIP `MESSAGE` (`<= 1,300 B`) routing + `msilo` offline buffer + webhook to `push-relay` & `acs-kds-msrp`, and `INVITE`/SDP routing to MSRP Focus. |
| `acs-kds-msrp` | Python 3.12 + FastAPI + asyncio TLS 1.3 | `8443/tcp` (HTTPS), `2855/tcp` (MSRP/TLS 1.3) | `GET /acs/config` (`RCC.14` XML w/ OTP & `?disable=1`), `/kds/v1/*` (`RCC.16` KeyPackage directory + Welcome queue w/ `409` epoch conflict check), `/ft/v1/*` (`RCC.07` HTTP-FT), `/push/register`, `/mailbox/drain` & `/mailbox/ack`, plus **RFC 4975 MSRP/TLS 1.3 Focus & Store-and-Forward** buffering `> 1,300 B` MLS Welcomes/Commits/group frames. |
| `push-relay` | Python 3.12 + FastAPI | `8085/tcp` (HTTP) | Constructs the opaque 24-byte frame (`0x01 \|\| flags \|\| timestampSec(6B BE) \|\| HMAC-SHA256[:16]`), encodes as **strictly 32 pure-ASCII unpadded Base64url characters (`[A-Za-z0-9_-]{32}`)**, and POSTs to registered UnifiedPush URLs (including `http://host.docker.internal:8090/push/{token}`). |
| `peer-bot` | Independent Rust `mls-rs 0.51.0` (`rust:1.85-slim`) | `127.0.0.1:8086/tcp` (control API) | Clean-room RFC 9420 CipherSuite `0x0001` (`CURVE25519_AES128`) interop oracle for `sip:+15550100200@ims.lab.local` (plus Charlie `+15550100300` for 3-party group tests), operating as an offline-mailbox-draining peer (sends outbound Digest-authenticated SIP/TLS `MESSAGE` & IMDN receipts, drains `/mailbox/drain` & KDS Welcomes, uploads KeyPackages, and auto-replies with encrypted MLS frames). |

## 1. Generate Lab CA & TLS 1.3 Certificates

```bash
cd lightrcs/docker
./certs/gen-lab-ca.sh
```

This creates:
- `certs/lab_ca.crt` & `certs/lab_ca.key` — self-signed Lab Root CA
- `certs/lab_ca.txt` — allowlisted `.txt` copy for optional `tool/src/main/assets/lab_ca.txt` (`light-builder` rejects `.pem`)
- `certs/server.crt`, `certs/server.key`, `certs/server-fullchain.crt` — 365-day TLS 1.3 server cert with SANs: `ims.lab.local`, `acs.lab.local`, `localhost`, `127.0.0.1`, `10.0.2.2`, `kamailio-ims`, `acs-kds-msrp`, `push-relay`, `peer-bot`
- `certs/lightrcs-lab-config.json` — pre-filled `LabToolConfig` JSON matching `ConfigImporter.kt` (import into LightOS Tool Manager as `config/lightrcs_config.json`)

## 2. Boot the Testbed

```bash
docker compose -f docker-compose.yml up -d --build
```

> **Apple Silicon (`arm64`) or GHCR Patch-Tag Fallback:**  
> `ghcr.io/kamailio/kamailio-ci:5.8.4-alpine` is verified live on GHCR (`linux/amd64`). To override the tag, set `KAMAILIO_IMAGE=ghcr.io/kamailio/kamailio-ci:5.8.6-alpine`. To run a native multi-arch Alpine 3.21 Kamailio 5.8.x build instead (zero Rosetta/QEMU emulation):
> ```bash
> docker compose -f docker-compose.yml -f docker-compose.fallback.yml up -d --build
> ```

## 3. Connect LightOS Android Emulator / Light Flip via ADB

Expose the Emulator's UnifiedPush receiver (`EmulatorHttpServer.PORT = 8090`) to `push-relay`'s `host.docker.internal:8090`, and optionally reverse-tunnel lab ports onto the device (`10.0.2.2` also reaches host ports directly from the Android Emulator):

```bash
# Forward host :8090 -> EmulatorHttpServer :8090 so push-relay hits http://host.docker.internal:8090/push/{token}
adb forward tcp:8090 tcp:8090

# Optional reverse tunnels if connecting via localhost instead of 10.0.2.2:
adb reverse tcp:5061 tcp:5061
adb reverse tcp:2855 tcp:2855
adb reverse tcp:8443 tcp:8443
```

## 4. Run Automated Verification

```bash
# Offline pure-Python wire-compatibility tests (zero Docker daemon required)
python3 scripts/test_wire_compat.py

# Full live E2E smoke test against running Docker containers
./scripts/smoke-test.sh
```

## Pre-Provisioned Lab Subscribers (`ims.lab.local`)

| Role | E.164 MSISDN | IMPU SIP URI | Digest Password |
|---|---|---|---|
| LightRCS Client (Emulator / Flip) | `+15550100100` | `sip:+15550100100@ims.lab.local` | `lab-rcs-pass-100` |
| Rust `peer-bot` (Bob) | `+15550100200` | `sip:+15550100200@ims.lab.local` | `lab-rcs-pass-200` |
| 3rd Group Member (Charlie) | `+15550100300` | `sip:+15550100300@ims.lab.local` | `lab-rcs-pass-300` |
