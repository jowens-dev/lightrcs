# LightOS Upstream PR Patchsets & Carrier RFC (`Deliverable B`)

This directory contains the upstream `light-sdk v0.4.7` (`f42dc89`) PR patch series and the Light Engineering / Gigs / AT&T carrier certification RFC required to move `light-rcs` from the local Docker UP 3.0 testbed (`Deliverable A`) to native, GMS-free consumer RCS Universal Profile 3.0 on **Light Flip** and **Light Phone III**.

> **Isolation Note:** The sibling `../light-sdk` checkout remains unmodified stock `light-sdk v0.4.7` (`f42dc89`) so `Deliverable A` (`:tool`) continues to build and validate strictly against unmodified `light-sdk v0.4.7`.

---

## Contents

| File | Description |
|---|---|
| [`GIGS_ATT_CARRIER_RFC.md`](./GIGS_ATT_CARRIER_RFC.md) | Executive engineering RFC for Light Engineering + Gigs/AT&T covering PR-1..PR-4, `lightphone/light-sdk#420` & `#243`, `com.lightos` `ROLE_SMS` SMS/MMS fallback unification, GSMA `TS.43` / TAC / 6–9 month MVNO bundle lead time, Apple Jibe Hub non-GMS precedent, `RCC.16` (`0x0002` P-256 + X.509v3) IOT, and UP 4.1 gRPC readiness. |
| [`patches/0001-pr1-trust-gated-rcs-messaging-capability.patch`](./patches/0001-pr1-trust-gated-rcs-messaging-capability.patch) | **PR-1:** Adds `LightToolPolicy.RCS_MESSAGING = "rcs-messaging"` and `LightConstants.CAPABILITY_RCS_MESSAGING_MARKER`. `ManifestGenerator` emits only `<meta-data android:name="com.thelightphone.sdk.CAPABILITY_RCS_MESSAGING" android:value="true" />` with **zero** telephony/IMS/SMS permissions in tool manifests, plus `RcsMessagingCapabilityTest` in `:plugin:test`. |
| [`patches/0002-pr2-nonblocking-rcs-sip-delegate-and-uicc-broker.patch`](./patches/0002-pr2-nonblocking-rcs-sip-delegate-and-uicc-broker.patch) | **PR-2:** Adds all 9 non-blocking `Rcs*` `LightServiceMethod` objects (registered in `allMethods` alongside `OpenBluetoothSettings`), typed `PUSH_INSTANCE_LOCAL` `RcsLocalEvent` DTOs, pure-Kotlin `RcsBrokerPolicy` (dual capability + trust returning `NoPermission`), `RcsPayloadValidator` (`headerSection <= 14 KiB`, `contentBase64 <= 48 KiB` / `<= 36 KiB` raw, total JSON `<= 64 KiB`, `challengeBase64 <= 512 B`), `RcsIccAuthRateLimiter` (10/min/UID), `RcsBrokerHost` / `RcsBrokerDispatcher`, `LightSdkServer` host hooks, `LightSdkService` wiring, and unit tests in `:sdk:shared:test` + `:sdk:server:test`. |
| [`patches/0003-pr3-unifiedpush-rfc8291-local-channel-coldstart-context.patch`](./patches/0003-pr3-unifiedpush-rfc8291-local-channel-coldstart-context.patch) | **PR-3 (Standalone-Ready for [`lightphone/light-sdk#420`](https://github.com/lightphone/light-sdk/issues/420)):** Completes `LightPushManager` RFC 8291 `PUSH_PUB_KEY`/`PUSH_AUTH_SECRET` persistence + clearing with `@JvmOverloads` 2-arg binary compatibility on `LightServerPushCredentials`; fixes offline `PUSH_CHANNEL_LOCAL` endpoint synthesis in `LightPushDistributor`; adds public-SDK-compatible `LightSdkServer.pushBroadcastOptionsProvider` calling `context.sendBroadcast(intent, null, options)`; adds backward-compatible cold-start `SealedLightContext` callbacks on `LightEntryPoint` (`onToolCreate`, `onPushNotification`, `onLocalMessage`) + 10 s bounded timeout & guarded `WAKE_LOCK` in `LightPushService`; fixes `EmulatorHttpServer` binary push body (`call.receive<ByteArray>()`, verified across `application/octet-stream`, `application/json`, and omitted `Content-Type`, complementing [`lightphone/light-sdk#243`](https://github.com/lightphone/light-sdk/issues/243)); adds unit tests across `:sdk:shared:test`, `:sdk:client:test`, `:sdk:server:test`, and `:sdk:emulator:testDebugUnitTest`. **Applies cleanly standalone directly onto stock `v0.4.7` (`f42dc89`) without PR-1/PR-2.** |
| [`patches/0004-pr4-audited-mls-aar-allowlist-option-a.patch`](./patches/0004-pr4-audited-mls-aar-allowlist-option-a.patch) | **PR-4:** Allowlists Option A (`com.wire:core-crypto-android` + `net.java.dev.jna:jna`) in `allowed-dependencies.txt` (documenting `builder/lightbuilder/native.py`'s transitive `.so` fail-closed rule and Option B direct-JNI Light-published `mls-rs`/`openmls` AAR), plus `MlsNativeAllowlistTest` in `:plugin:test`. |

---

## Apply & Test on a Clean `light-sdk v0.4.7` Clone

### Full 4-Patch Series (`PR-1` .. `PR-4`)

```bash
# 1. Create an isolated clone of unmodified light-sdk v0.4.7 (f42dc89)
git clone https://github.com/lightphone/light-sdk.git /tmp/light-sdk-verify
cd /tmp/light-sdk-verify && git checkout v0.4.7
cp /path/to/lightrcs/local.properties /tmp/light-sdk-verify/local.properties

# 2. Dry-run verify all 4 patches apply cleanly with zero conflicts
git apply --check \
  /path/to/lightrcs/rfc/patches/0001-pr1-trust-gated-rcs-messaging-capability.patch \
  /path/to/lightrcs/rfc/patches/0002-pr2-nonblocking-rcs-sip-delegate-and-uicc-broker.patch \
  /path/to/lightrcs/rfc/patches/0003-pr3-unifiedpush-rfc8291-local-channel-coldstart-context.patch \
  /path/to/lightrcs/rfc/patches/0004-pr4-audited-mls-aar-allowlist-option-a.patch

# 3. Apply as clean sequential commits
git am \
  /path/to/lightrcs/rfc/patches/0001-pr1-trust-gated-rcs-messaging-capability.patch \
  /path/to/lightrcs/rfc/patches/0002-pr2-nonblocking-rcs-sip-delegate-and-uicc-broker.patch \
  /path/to/lightrcs/rfc/patches/0003-pr3-unifiedpush-rfc8291-local-channel-coldstart-context.patch \
  /path/to/lightrcs/rfc/patches/0004-pr4-audited-mls-aar-allowlist-option-a.patch

# 4. Run full Gradle verification across plugin, shared, server, client, and emulator
JAVA_HOME=/opt/homebrew/opt/openjdk@21 ./gradlew \
  -Porg.gradle.java.installations.paths=/Users/yella4jella/.gradle/jdks/temurin-17/Contents/Home \
  --max-workers=2 \
  :plugin:test :sdk:shared:test :sdk:server:test :sdk:client:test \
  :sdk:emulator:compileDebugKotlin :sdk:emulator:testDebugUnitTest
```

### Standalone `PR-3` (Ready for [`lightphone/light-sdk#420`](https://github.com/lightphone/light-sdk/issues/420))

```bash
git checkout -b fix/coldstart-push-context v0.4.7
git apply --check /path/to/lightrcs/rfc/patches/0003-pr3-unifiedpush-rfc8291-local-channel-coldstart-context.patch
git am /path/to/lightrcs/rfc/patches/0003-pr3-unifiedpush-rfc8291-local-channel-coldstart-context.patch
```

---

## Empirical Verification Summary (Recorded Against `light-sdk v0.4.7` / `f42dc89`)

### Full 4-Patch Series (`PR-1` .. `PR-4`)

| Module / Task | Total Tests | Failures / Errors | Key New Test Suites Verified |
|---|---:|---:|---|
| `:plugin:test` | 116 | 0 / 0 | `RcsMessagingCapabilityTest` (7), `MlsNativeAllowlistTest` (1) |
| `:sdk:shared:test` | 9 | 0 / 0 | `LightServiceMethodTest` (existing completeness check), `RcsServiceMethodTest` (3), `LightServerPushCredentialsTest` (2) |
| `:sdk:server:test` (Debug & Release) | 109 × 2 | 0 / 0 | `RcsBrokerTest` (6), `LightPushDistributorTest` (3) |
| `:sdk:client:test` (Debug & Release) | 121 × 2 | 0 / 0 | `LightPushManagerAndServiceTest` (4) |
| `:sdk:emulator:testDebugUnitTest` | 30 | 0 / 0 | `EmulatorPushBinaryBodyTest` (1 — live embedded Netty w/ `ContentNegotiation { json() }` across `application/octet-stream`, `application/json`, and omitted `Content-Type`) |
| `builder/lightbuilder/native.py` | PASS | 0 / 0 | Direct `load_allowlist` + `is_allowed` verification for `com.wire:core-crypto-android` & `net.java.dev.jna:jna` |

### Standalone `PR-3` Directly on Stock `light-sdk v0.4.7` (`f42dc89`)

| Module / Task | Total Tests | Failures / Errors | Key New Test Suites Verified |
|---|---:|---:|---|
| `:plugin:test` | 108 | 0 / 0 | Stock v0.4.7 suite intact |
| `:sdk:shared:test` | 6 | 0 / 0 | `LightServerPushCredentialsTest` (2) |
| `:sdk:server:test` (Debug & Release) | 103 × 2 | 0 / 0 | `LightPushDistributorTest` (3) |
| `:sdk:client:test` (Debug & Release) | 121 × 2 | 0 / 0 | `LightPushManagerAndServiceTest` (4) |
| `:sdk:emulator:testDebugUnitTest` | 30 | 0 / 0 | `EmulatorPushBinaryBodyTest` (1) |
