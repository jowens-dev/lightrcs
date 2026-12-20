# LightRCS — Open-Standard GSMA RCS Universal Profile 3.0 for LightOS (Light Flip & Light Phone III)

Pure-Kotlin GSMA Universal Profile 3.0 (`RCC.07`, `RCC.14`, `RCC.16` / IETF RFC 9420 MLS) messaging tool built for **LightOS (`light-sdk v0.4.7`)**, paired with a local Dockerized IMS/MSRP/MLS testbed (**Deliverable A**) and upstream `light-sdk` / carrier platform patches (**Deliverable B**).

## Honest Scope Notice
- **Live Gigs/AT&T consumer P2P RCS** cannot run from an unprivileged third-party LightOS SDK tool on stock `light-sdk v0.4.7` (which blocks telephony/SIM/SMS/IMS APIs and runs on a locked bootloader without GMS).
- **Deliverable A (`tool/` + `docker/`)** compiles and runs **today** against unmodified `light-sdk v0.4.7` (`f42dc89`) and a local Dockerized GSMA UP 3.0 + Rust `mls-rs` lab (or open-ACS non-Jibe carriers), featuring a D-pad/T9-first Light Flip UI (`480×640`, `>= 12.sp` floor), wake-up-only push tickle resilience (aligned with [`lightphone/light-sdk#243`](https://github.com/lightphone/light-sdk/issues/243)'s LightOS cloud push gateway `{}` / `Content-Type` behavior), and a Phase 1 pure-Kotlin RFC 9420 `0x0001` lab MLS engine (`[MLS-LAB]`).
- **Deliverable B (`rfc/`)** provides 4 tested, `git am`-ready patches against `light-sdk v0.4.7` (`f42dc89`): trust-gated `rcs-messaging` capability, non-blocking Android 14 `SipDelegate`/UICC/MSRP broker, standalone-applicable UnifiedPush RFC 8291 + offline `PUSH_INSTANCE_LOCAL` + cold-start `SealedLightContext` (addressing [`lightphone/light-sdk#420`](https://github.com/lightphone/light-sdk/issues/420)) + `EmulatorHttpServer` binary fix, and audited Rust MLS AAR allowlisting, plus the Gigs/AT&T TS.43 carrier onboarding RFC ([rfc/GIGS_ATT_CARRIER_RFC.md](rfc/GIGS_ATT_CARRIER_RFC.md)).

## Repository Layout
```text
lightrcs/
├── light-sdk/       # Unmodified light-sdk v0.4.7 (f42dc89)
├── tool/            # Pure-Kotlin LightOS SDK tool (ONLY dir extracted by light-builder)
├── docker/          # Local GSMA UP 3.0 lab: Kamailio SIP/TLS, ACS/KDS/HTTP-FT/MSRP Focus, Push Relay, Rust mls-rs Peer Bot
└── rfc/             # Deliverable B: 4 tested upstream light-sdk v0.4.7 git patches + Gigs/AT&T Carrier RFC
```

## Quick Commands

### Build, Unit Tests & Lint (`tool/`)
```bash
JAVA_HOME=/opt/homebrew/opt/openjdk@21 ./gradlew \
  -Porg.gradle.java.installations.paths=/Users/yella4jella/.gradle/jdks/temurin-17/Contents/Home \
  :tool:assembleDebug :tool:assembleRelease -DlightSdk.unsigned=true :tool:testDebugUnitTest :tool:lintDebug
```

### Verify `light-builder` Cloud Packaging
```bash
PYTHONPATH=light-sdk/builder python3 -m lightbuilder prepare \
  --dev-repo . --workspace-tool /tmp/lightrcs-ws/tool --tool-path tool --output-dir /tmp/lightrcs-out
```

### Local Docker GSMA UP 3.0 Lab
See [docker/README.md](docker/README.md):
```bash
./docker/certs/gen-lab-ca.sh
docker compose -f docker/docker-compose.yml up -d
./docker/scripts/smoke-test.sh
```

### Upstream `light-sdk` Patches (`rfc/`)
See [rfc/README.md](rfc/README.md) for `git am` application and full `:sdk:shared:test :sdk:server:test :sdk:client:test :plugin:test :sdk:emulator:testDebugUnitTest` commands.
