# RFC: Native Non-GMS GSMA RCS Universal Profile 3.0 on LightOS (Light Flip & Light Phone III)

- **Document ID:** `LIGHTOS-RFC-RCS-UP30-001`
- **Status:** Proposed Engineering & Carrier Certification Blueprint (with Verified `light-sdk v0.4.7` Patchsets)
- **Target Audience:** Light Engineering (`light-sdk` / `com.lightos` platform team), Gigs MVNO Platform Engineering, AT&T MNO RCS & Entitlement Partner Engineering
- **Baseline SDK:** `light-sdk v0.4.7` (commit `f42dc89`, Kotlin `2.3.20`, AGP `8.12.3`, `compileSdk 36`, `minSdk 34`, `targetSdk 34`)
- **Target Hardware:** Light Flip (2.8" 480×640 OLED, D-pad + T9 keypad, Nano SIM + eSIM, 5G, 1,800 mAh) & Light Phone III
- **Target Carrier Path:** Light Service Plan on **Gigs** (MVNO riding **AT&T** MNO; consumer P2P RCS interconnected via Google Jibe Hub under GSMA `TS.43` / `RCC.07` / `RCC.14` / `RCC.16`)

---

## 1. Executive Summary

LightOS tools run inside a deliberately hardened sandbox (`light-sdk v0.4.7`): hand-written manifests are forbidden, only 14 non-telephony permissions are allowlisted, `LightSdkPlugin` statically blocks `getSystemService()` and reflection, and `lightbuilder/native.py` fails closed on unallowlisted native `.so` libraries. That sandbox makes **zero-GMS, third-party consumer RCS impossible from user-space alone** because live US MNO/MVNO RCS (Gigs/AT&T) requires:

1. **UICC EAP-AKA authentication** (`TelephonyManager.getIccAuthentication`, `USE_ICC_AUTH_WITH_DEVICE_IDENTIFIER`, `signature|appop`),
2. **Android 14 IMS Single Registration** (`SipDelegateManager` + `ProvisioningManager`, `PERFORM_IMS_SINGLE_REGISTRATION`, `internal|role` requiring `ROLE_SMS`),
3. **Restricted IMS PDN routing** for session-mode MSRP (`> 1,300 B` MLS Welcomes, Commits, and group chats via `ConnectivityManager.requestNetwork(NET_CAPABILITY_IMS)`, `CONNECTIVITY_USE_RESTRICTED_NETWORKS`, `signature|privileged`),
4. **Reliable Doze-safe local & remote push delivery** with cold-start `SealedLightContext` and RFC 8291 key persistence, and
5. **Audited native Rust MLS** supporting **GSMA `RCC.16` cipher suite `0x0002` (`P-256`) + X.509v3 PKI** credentials.

Crucially, `com.lightos` **already runs at `SYSTEM_UID (1000)` + `FLAG_SYSTEM`** (`LightSdkServer.kt:96-101`) and already holds `ROLE_SMS` and `READ_SMS` (`sdk/server/src/main/AndroidManifest.xml:11`, `SmsMmsBackupDataSource.kt:28-29`). By merging **four surgical upstream PRs (`PR-1` through `PR-4`)** into `light-sdk` and executing a **6–9 month Gigs/AT&T GSMA `TS.43` entitlement & TAC whitelisting track**, Light can ship standards-compliant, GMS-free consumer RCS UP 3.0 with Apple Messages and Google Messages interoperability — **without installing Google Play Services, without granting telephony permissions to sandboxed tools, and without operating any Light-hosted telecom core servers**.

---

## 2. How PR-1 Through PR-4 Unlock Native Non-GMS RCS on Light Flip & LP3

All four patches are exported as clean `git format-patch` files in [`patches/`](./patches/) and have been empirically compiled and unit-tested against real `light-sdk v0.4.7` (`f42dc89`). Additionally, `PR-3` (`0003-pr3`) applies and passes all unit tests **standalone directly onto clean `v0.4.7`** without `PR-1`/`PR-2`, ready for upstream submission once Light green-lights [`lightphone/light-sdk#420`](https://github.com/lightphone/light-sdk/issues/420).

### 2.1 PR-1: Trust-Gated `rcs-messaging` Capability (`0001-pr1-trust-gated-rcs-messaging-capability.patch`)

- **Changes:**
  - Adds `LightToolPolicy.RCS_MESSAGING = "rcs-messaging"` to `ALLOWED_CAPABILITIES` in `plugin/.../LightToolMetadata.kt` and `LightConstants.CAPABILITY_RCS_MESSAGING_MARKER = "com.thelightphone.sdk.CAPABILITY_RCS_MESSAGING"` in `sdk/shared/.../LightConstants.kt`.
  - `ManifestGenerator.kt` emits **only** the `<meta-data android:name="com.thelightphone.sdk.CAPABILITY_RCS_MESSAGING" android:value="true" />` marker.
- **Privilege-Separation Invariant:**
  - **Zero** Android telephony, SIM, SMS, MMS, or IMS permissions are added to `ALLOWED_PERMISSIONS` or `CAPABILITY_IMPLIED_PERMISSIONS`. Even a tool declaring `capabilities = ["rcs-messaging"]` cannot declare `READ_PHONE_STATE`, `PERFORM_IMS_SINGLE_REGISTRATION`, `USE_ICC_AUTH_WITH_DEVICE_IDENTIFIER`, or `READ_SMS` in `lighttool.toml`.
  - Every carrier/IMS capability stays strictly inside `com.lightos` (`uid=1000`) and requires **both** this build-generated marker **and** Light's runtime Trust Bundle authorization.

### 2.2 PR-2: Non-Blocking `uid=1000` Android 14 `SipDelegate`, UICC & IMS-PDN MSRP Broker (`0002-pr2-nonblocking-rcs-sip-delegate-and-uicc-broker.patch`)

- **Why Non-Blocking Matters:** `LightSdkService.handleRequest()` executes synchronously inside `Binder.onTransact` (`LightSdkService.kt:58-124`) under a `5 s` client timeout (`LightServiceConnection.kt:164`). All IMS registration, SIP send, and MSRP tunnel operations therefore enqueue onto a dedicated `imsExecutor` inside `com.lightos` and acknowledge in `< 50 ms`, streaming async callbacks back via `LightPushDistributor.sendLocalMessage(...)` on `PUSH_INSTANCE_LOCAL`.
- **9 New `LightServiceMethod` Definitions (ALL registered in `allMethods`):**
  1. `RcsGetSubscriptionInfo`: Read-only MSISDN, MCC/MNC, `carrierId`, `imsSingleRegSupported`, `acsEntitlementUrl`, and `activeImsRegistered` snapshot (**never exposes raw IMSI, IMEI, or ICCID**).
  2. `RcsIccAuthenticate`: Scoped `TS.43 §2.8` UICC EAP-AKA/SIM challenge proxy accepting `appType` (`APPTYPE_USIM = 2`, `APPTYPE_ISIM = 5`), `authType` (`AUTHTYPE_EAP_SIM = 128`, `AUTHTYPE_EAP_AKA = 129`), and `challengeBase64 <= 512 B`. Guarded by `RcsIccAuthRateLimiter` (**max 10 calls/min per UID**, returning `status = "RATE_LIMITED"`).
  3. `RcsPublishAutoConfig`: Publishes `RcsClientConfiguration` (`UP_3.0`, vendor/version) and forwards ACS XML into AOSP `ProvisioningManager.notifyRcsAutoConfigurationReceived(...)`.
  4. `RcsManageSipDelegate`: Non-blocking `CREATE`/`DESTROY` for AOSP `SipDelegateManager.createSipDelegate(...)` with GSMA UP 3.0 ICSI/IARI feature tags.
  5. `RcsSendSipMessage`: Non-blocking outbound SIP message carrying `configVersion: Long` (required by `SipDelegateConnection.sendMessage(SipMessage, configVersion)`), `transactionId`, `startLine`, `headerSection`, and `contentBase64`.
  6. `RcsNotifySipMessageReceived`: Wraps `SipDelegateConnection.notifyMessageReceived(viaTransactionId)`.
  7. `RcsNotifySipMessageReceiveError`: Wraps `SipDelegateConnection.notifyMessageReceiveError(viaTransactionId, reason)`.
  8. `RcsCleanupSipSession`: Wraps `SipDelegateConnection.cleanupSession(callId)`.
  9. `RcsManageMsrpTunnel`: Opens/closes an authenticated `127.0.0.1` loopback TCP relay bound inside `com.lightos` to `ConnectivityManager.requestNetwork(NET_CAPABILITY_IMS)` for session-mode MSRP/TLS (`> 1,300 B` MLS Welcomes, Commits, and group chats), returning `(tunnelId, loopbackPort, sessionBearerHex)` so the tool terminates TLS 1.3 end-to-end with SNI set to the carrier's remote MSRP host. Binary media (photos, voice notes) uses direct `OkHttp` `RCC.07` HTTP-FT and **never crosses Binder**.
- **Typed `PUSH_INSTANCE_LOCAL` Async Events (`RcsLocalEvent.kt`):**
  - `sip_delegate_created`, `sip_config_changed` (defaulting `imei = "REDACTED"`), `sip_feature_tags_changed`, `sip_rx`, `sip_tx_ack`, `sip_tx_failed`, `sip_delegate_destroyed`.
- **Hard Security & Binder Bounds Enforced Server-Side (`sdk/server/.../rcs/`):**
  - **Dual Authorization (`RcsBrokerPolicy`):** Every package sharing `callingUid` MUST carry `CAPABILITY_RCS_MESSAGING` **and** pass `LightSdkServer.isRcsCallerAuthorized(callingUid, packageName)` (fail-closed `{ _, _ -> false }` by default); otherwise `LightResult.ErrorCode.NoPermission` is returned before payload decoding or host invocation.
  - **Binder Buffer Protection (`RcsPayloadValidator`):** Strictly enforces UTF-8 byte caps protecting Android's shared `1 MiB` Binder buffer: `headerSection <= 14 KiB` (`14,336 B`), `contentBase64 <= 48 KiB` (`49,152 B`, decoded raw `<= 36 KiB` / `36,864 B`), total Binder JSON `<= 64 KiB` (`65,536 B`), `challengeBase64 <= 512 B`, CR/LF injection rejection in `startLine`, and strict Base64 validation — rejecting violations with `LightResult.ErrorCode.InvalidParameters`.
- **Emulator Mocking Contract:** `sdk/emulator` does **not** claim `ROLE_SMS`; it injects a deterministic mock `RcsBrokerHost` into `LightSdkServer.rcsBrokerHost` for local integration testing.

### 2.3 PR-3: UnifiedPush RFC 8291, Offline Local Channel, Cold-Start Context, Doze Hook & Binary Emulator Fix (`0003-pr3-unifiedpush-rfc8291-local-channel-coldstart-context.patch`)

Fixes five platform-wide UnifiedPush defects verified in `light-sdk v0.4.7` (`f42dc89`), directly addressing upstream [`lightphone/light-sdk#420`](https://github.com/lightphone/light-sdk/issues/420) (missing `SealedLightContext` on cold-start push wake) and aligning local/emulator push delivery with [`lightphone/light-sdk#243`](https://github.com/lightphone/light-sdk/issues/243) (LightOS cloud push gateway `{}` / `Content-Type` behavior):

1. **RFC 8291 Key Persistence & Binary Compatibility (`LightPushManager.kt`, `LightServerData.kt`):**
   - Completes `// TODO save pubKeySet` by persisting `PUSH_PUB_KEY` (`pubKeySet.pubKey`) and `PUSH_AUTH_SECRET` (`pubKeySet.auth`), clearing stale keys when `pubKeySet == null`, and removing all 4 keys in `clearPushCredentials()`.
   - Adds `@JvmOverloads` optional `pubKey: String? = null` and `authSecret: String? = null` to `LightServerPushCredentials`, preserving the exact 2-argument `(String, Instant)` JVM constructor for existing compiled tools.
2. **Offline `PUSH_CHANNEL_LOCAL` Registration (`LightPushDistributor.kt`):**
   - Bypasses `LightSdkServer.pushEndpointFetcher` when `channel == LightConstants.PUSH_CHANNEL_LOCAL`, synthesizing `"local://$callerPackage/$token"` directly offline so local SIP delegate callbacks register even without internet/cloud push connectivity.
3. **Android 14 Doze-Safe Broadcast Hook — Public SDK Stub Compatible (`LightSdkServer.kt`, `LightPushDistributor.kt`):**
   - Because `sdk/server` compiles against public `compileSdk = 36` (`android.jar`) where `BroadcastOptions.setTemporaryAppAllowlist(...)` is `@SystemApi` (void return), `LightSdkServer` exposes `var pushBroadcastOptionsProvider: ((packageName: String) -> Bundle?)? = null`.
   - `LightPushDistributor.sendMessage(...)` calls the public Android 14 API `context.sendBroadcast(intent, null, options)` when the provider returns a non-null `Bundle`, and falls back to `context.sendBroadcast(intent)` when null.
   - `com.lightos` (compiled against AOSP `@SystemApi` stubs) wires the hook at startup:
     ```kotlin
     LightSdkServer.pushBroadcastOptionsProvider = { _ ->
         BroadcastOptions.makeBasic().apply {
             setTemporaryAppAllowlist(
                 10_000L,
                 PowerExemptionManager.TEMPORARY_ALLOW_LIST_TYPE_FOREGROUND_SERVICE_ALLOWED,
                 PowerExemptionManager.REASON_PUSH_MESSAGING,
                 "light-push",
             )
         }.toBundle()
     }
     ```
4. **Cold-Start `SealedLightContext` ([`lightphone/light-sdk#420`](https://github.com/lightphone/light-sdk/issues/420)), `PUSH_INSTANCE_LOCAL` Routing & Guarded Wakelock (`EntryPoint.kt`, `LightSdkApplication.kt`, `LightPushService.kt`, `sdk/client/src/main/AndroidManifest.xml`):**
   - Adds backward-compatible default methods on `LightEntryPoint`: `onToolCreate(context, serverData)`, `onPushNotification(context, data)`, and `onLocalMessage(context, data)`.
   - `LightPushService.onMessage(...)` routes both `PUSH_INSTANCE_REMOTE` and `PUSH_INSTANCE_LOCAL` with an application-backed `SealedLightContext(applicationContext)`, a bounded `10_000 ms` coroutine timeout (`withTimeoutOrNull`), and a `try/finally`-guarded `PowerManager.PARTIAL_WAKE_LOCK` (with `<uses-permission android:name="android.permission.WAKE_LOCK" />` declared in `sdk/client/src/main/AndroidManifest.xml`).
5. **Binary Push Payload Preservation & Gateway Interop (`EmulatorHttpServer.kt`, [`lightphone/light-sdk#243`](https://github.com/lightphone/light-sdk/issues/243)):**
   - Replaces `call.receiveText()` / `body.toByteArray()` (which corrupted arbitrary binary bytes with UTF-8 `U+FFFD`) with `call.receive<ByteArray>()` and logs only `body.size` bytes, verified under `ContentNegotiation { json() }` for `application/octet-stream`, `application/json`, and omitted `Content-Type`.
   - **LightOS Cloud Gateway Resilience (`#243`):** Upstream issue [`lightphone/light-sdk#243`](https://github.com/lightphone/light-sdk/issues/243) (closed Oct 2026) documented that LightOS's production cloud push gateway historically treated remote pushes as wake-up-only signals — silently dropping requests carrying a `Content-Type` header (returning HTTP 204) and replacing every delivered payload with `{}`. Accordingly, `light-rcs` treats remote pushes strictly as opaque wake-up tickles (draining the RCS mailbox on wake) and avoids relying on plaintext remote push payloads, while carrier `SipDelegate` callbacks flow over `PUSH_INSTANCE_LOCAL` without traversing the cloud gateway.

### 2.4 PR-4: Audited Native Rust MLS AAR Allowlist (`0004-pr4-audited-mls-aar-allowlist-option-a.patch`)

- **Why Required:** Phase 1's pure-Kotlin BouncyCastle MLS engine (`0x0001` X25519/Ed25519 + `BasicCredential`) is **lab-only**. Production GSMA `RCC.16` interop with Apple Messages and Google Messages requires an audited native Rust MLS library supporting **cipher suite `0x0002` (`P-256`) + X.509v3 PKI** with deterministic secret zeroization.
- **Option A (Included Patch — Existing Maven Central Coordinates):**
  - Adds **both** `com.wire:core-crypto-android` **and** `net.java.dev.jna:jna` to `plugin/.../allowed-dependencies.txt` (following the existing `de.connect2x.trixnity:trixnity-client-cryptodriver-libolm` precedent on line 40).
  - **Critical `native.py` Invariant (`builder/lightbuilder/native.py:8-10`):** `lightbuilder/native.py` hashes `.so` files **only** from Maven coordinates directly matched by `allowed-dependencies.txt` and **fails closed** on transitive native AARs (`libjnidispatch.so`). Therefore both coordinates MUST be allowlisted and consuming tools must explicitly declare `implementation("net.java.dev.jna:jna:<exact-ver>@aar")`.
- **Option B (Recommended Long-Term Production Path):**
  - Light Engineering publishes a minimal, reproducibly-built `arm64-v8a` Android AAR wrapping AWS `mls-rs` (or `openmls`) over **direct JNI** (zero JNA runtime, zero `libjnidispatch.so`) under `com.thelightphone` on Maven Central. This shrinks the signing inventory to **one** allowlist entry and **one** audited `.so` SHA-256 hash.

### 2.5 Light Flip 1,800 mAh Battery & Radio Efficiency Impact

| Architecture | Radio Wakeup Pattern | Est. Daily Battery Draw (% of 1,800 mAh) | Verdict |
|---|---|---|---|
| Persistent user-space SIP/TLS keepalive (`RFC 5626` every 45 s) | ~1,920 cellular RRC wakes/day | **~670 mAh/day (37%)** | **FORBIDDEN** |
| Deliverable A Lab / Open-OTT (UnifiedPush 32B ASCII tickle + 30 s socket teardown) | Wakes only on message + WorkManager fallback | **~15–25 mAh/day (0.8–1.4%)** | Lab / OTT acceptable |
| **Deliverable B (`com.lightos` `SipDelegate` + `PUSH_INSTANCE_LOCAL`)** | **Piggybacks on baseband VoLTE/IMS PDN paging (0 extra keepalives)** | **~5–10 mAh/day (< 0.6%)** | **PRODUCTION OPTIMAL** |

---

## 3. `com.lightos` `ROLE_SMS` & SMS/MMS Fallback Unification Architecture

On Android 14 (`targetSdk 34`), `android.permission.PERFORM_IMS_SINGLE_REGISTRATION` carries `protectionLevel="internal|role"`, meaning **only the holder of `android.app.role.SMS` (`ROLE_SMS`) can create an AOSP `SipDelegate`**. On Light phones, `com.lightos` holds `ROLE_SMS` and owns the native SMS/MMS Messaging experience (and `SmsMmsBackupDataSource.kt:28-29` already anticipates backing up RCS through the Telephony provider).

Because SMS/MMS fallback is mandatory whenever a peer is offline without RCS capability, a group contains an SMS-only member, or a user texts 911, **LightOS must not split SMS/MMS and RCS into two separate inboxes**. Two clean unification topologies are supported by PR-1..PR-4:

| Topology | Mechanism | Pros | Trade-Offs |
|---|---|---|---|
| **Topology 1 (Recommended for Flip GA):** Unified LightOS Messaging Thread Store | `com.lightos` hosts the shared thread/message DB and embeds `light-rcs`'s pure-Kotlin protocol/MLS core (or binds the trust-approved `io.lightrcs.tool` engine as its RCS transport backend), projecting RCS + SMS/MMS into one D-pad/T9 conversation list and one `SmsMmsBackupDataSource` backup stream. | Zero split-inbox UX; single notification stream; seamless automatic SMS fallback on SIP `404`/`480`; E911/Text-to-911 never leaves native SMS. | Requires coordinating LightOS Messaging release cadence with RCS engine updates. |
| **Topology 2 (Modular Tool Bridge):** `com.lightos` SMS/MMS Fallback IPC Extension | Authorized `rcs-messaging` tool manages RCS threads directly while `com.lightos` adds two companion `LightServiceMethod` calls (`RcsSendSmsFallback`, `RcsQuerySmsThreadMirror`) backed by `SmsManager` / Telephony provider, keeping `ROLE_SMS` and `911` routing strictly inside `com.lightos`. | Faster independent iteration on the RCS client tool via Tool Library signing pipeline. | Requires explicit deduplication and contact-thread synchronization between LightOS SMS UI and the RCS tool. |

**Non-Negotiable Safety Invariant (Both Topologies):** Emergency numbers (`911`, `112`, carrier-configured ECCs) MUST bypass RCS unconditionally and route strictly through native `com.lightos` `SmsManager` (FCC Text-to-911 compliance).

---

## 4. Gigs / AT&T Carrier Enablement, Entitlement & Jibe Hub Interconnect Track

### 4.1 Apple iOS 18+/26 Non-GMS Precedent

Apple's deployment of RCS on iOS 18+ (and UP 3.0 MLS in iOS 26) proved that **major US MNOs — including AT&T — support fully non-GMS, GSMA-standard RCS clients interconnected with Google Jibe Hub** when the handset authenticates via GSMA `TS.43` entitlement, uses a carrier-whitelisted TAC + OEM User-Agent, and registers over the baseband IMS PDN (`RCC.07` / `RCC.14` / `RCC.16`). Following this exact precedent eliminates any need for Light to host an RCS Application Server, SIP registrar, or Jibe peering agreement of its own.

### 4.2 Gigs MVNO + AT&T MNO Commercial & Technical Gates (6–9 Month Lead Time)

> **Critical Schedule Warning — MVNO Carrier-Bundle Lag:**  
> On AT&T's network, first-party AT&T SIMs and Tier-1 OEMs (Apple, Samsung, Pixel) receive RCS entitlement & carrier-bundle rollouts **months ahead of MVNO sub-brands**. Because Light Service Plan rides **Gigs on AT&T**, Light Engineering and Business Development **MUST initiate the Gigs/AT&T entitlement track 6–9 months prior to Light Flip GA**.

| Gate | Owner(s) | Exact Technical Deliverable | Exit Criterion |
|---|---|---|---|
| **1. GSMA TAC & OEM User-Agent Whitelisting** | Light HW/OS + Gigs + AT&T | Submit Light Flip (and LP3) 8-digit GSMA **TAC** allocations and LightOS `TS.43` / `RCC.14` HTTP `User-Agent` (`IM-client/OMA1.0 LIGHT/LightFlip-...`) + `RcsClientConfiguration` (`UP_3.0`, `rcsVersion=8.0`) to AT&T's TS.43 Entitlement Server via Gigs. | AT&T TS.43 server responds `200 OK` with valid `<wap-provisioningdoc>` (`vers > 0`, valid `ftHTTPCSURI`, KDS/MLS params) for a live Gigs SIM on Light Flip hardware. |
| **2. Gigs MVNO CarrierConfig Propagation** | Gigs + AT&T + LightOS | Populate AOSP `CarrierConfig` for Gigs's AT&T MVNO `carrier_id` / `GID1` / `SPN` (`KEY_IMS_RCS_PACKAGE_NAME_STRING = "com.lightos"`, `KEY_RCS_CONFIG_SERVER_URL_STRING`, `KEY_CARRIER_RCS_PROVISIONING_REQUIRED_BOOL = true`, `ImsConfig` single-registration flags). | `RcsGetSubscriptionInfo` reports `imsSingleRegSupported = true`, non-null `acsEntitlementUrl`, and `activeImsRegistered = true` on stock Gigs SIM. |
| **3. Jibe Hub Non-GMS Interconnect Verification** | AT&T / Gigs (optional Mavenir/Sinch fallback) | Confirm Gigs's AT&T wholesale MVNO profile routes non-GMS `TS.43`-provisioned handsets to AT&T's existing **Google Jibe Hub** P2P interconnect (matching iPhone on AT&T). Only if Gigs's wholesale contract excludes Jibe Hub, evaluate a Gigs-hosted carrier RCS AS (Mavenir / Sinch) with Jibe peering. | Live 1:1 and multi-party group messages + HTTP-FT photos + IMDN receipts round-trip between Light Flip (Gigs SIM), Google Messages (AT&T/Verizon/T-Mobile), and Apple Messages (iOS 18+/26). |
| **4. Regulatory & Legal Sign-Off** | Light Legal + Gigs Compliance | Verify FCC Text-to-911 stays strictly on native `com.lightos` SMS; confirm CALEA compliance posture aligns with Apple/Google's GSMA `RCC.16` MLS E2EE deployment; publish user-facing carrier/ACS/KDS data-flow disclosure per `TOOL_GUIDELINES.md:13-15`. | Written compliance sign-off prior to public Light Flip GA. |

---

## 5. GSMA UP 3.0 `RCC.16` IOT Certification & UP 4.1 gRPC Readiness

### 5.1 Production `RCC.16` Cryptographic & PKI Requirements

| Dimension | Deliverable A (Local Docker Lab) | Production GSMA UP 3.0 `RCC.16` (Deliverable B + PR-4) |
|---|---|---|
| **MLS Engine Implementation** | `BouncyCastleMlsEngine` (`LAB_EXPERIMENTAL_JVM`, pure Kotlin + `bcprov-jdk18on` lightweight APIs) | `NativeMlsEngine` (`AUDITED_NATIVE_RUST`, Wire CoreCrypto Option A or Light direct-JNI `mls-rs`/`openmls` Option B) |
| **MLS Cipher Suite** | `0x0001` (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`) | **`0x0002` (`MLS_128_DHKEMP256_AES128GCM_SHA256_P256`)** |
| **Credential & Identity PKI** | `BasicCredential` (`sip:+1555...`) | **X.509v3 `X509Credential`** signed by carrier ACS/KDS Certificate Authority + certificate transparency / revocation checks |
| **UI Security Indicator** | Permanent `[MLS-LAB]` badge (never claims production E2EE) | `[E2E]` verified indicator + 60-digit MLS-Exporter SAS / QR safety number |

### 5.2 GSMA / AT&T Interoperability Test (IOT) Matrix

Before commercial launch on Gigs/AT&T, execute the full IOT suite against Google Messages (Android) and Apple Messages (iOS):
1. **Provisioning (`TS.43` + `RCC.14`):** First-boot EAP-AKA (`APPTYPE_ISIM=5` / `APPTYPE_USIM=2`), `SYNC_FAILURE` (`AUTS`) resync, `vers=0` remote carrier disable/revocation, SIM swap reprovisioning.
2. **SIP/MSRP Transport (`RCC.07`):** Pager-mode `MESSAGE` (`<= 1,300 B`), session-mode MSRP/TLS (`> 1,300 B`) over `RcsManageMsrpTunnel` (`NET_CAPABILITY_IMS`), `SipDelegate` `configVersion` rotation during Wi-Fi Calling <-> 5G handoff, and `cleanupSession` dialog teardown.
3. **MLS E2EE (`RCC.16`):** 1:1 & up-to-100-member group chat with `0x0002` P-256 + X.509v3, KDS `KeyPackage` replenishment, concurrent Commit `409` epoch conflict rollback, member removal post-compromise forward secrecy, and encrypted `message/mls-rcs-file-info` photo/AAC voice-note HTTP-FT.
4. **Doze & Standby Endurance:** 24-hour Deep Doze soak on Light Flip verifying `< 2 s` incoming delivery via `PUSH_INSTANCE_LOCAL` + `BroadcastOptions` temporary allowlist and `< 1%` daily standby battery delta.

### 5.3 Future-Proofing for GSMA Universal Profile 4.1 (Mid-2026 gRPC Transport)

GSMA Universal Profile 4.1 introduces an optional HTTP/2 **gRPC transport** alongside legacy SIP/MSRP to simplify mobile connectivity and reduce IMS signaling overhead. Because `light-rcs` isolates **100% of network framing** behind the `io.lightrcs.transport.RcsTransport` interface (`connect`, `disconnect`, `send`, `sendImdn`, `sendTyping`, `drainPendingMailbox`, `incomingEvents`), adopting UP 4.1 gRPC requires **only** adding a new `Up41GrpcTransport` implementation (and allowlisting the corresponding gRPC client coordinate or LightOS transport broker method) with **zero changes** to `MlsEngine`, Room 2.7.0 persistence, `KeyMaterialStore`, or Light Flip D-pad/T9 UI.

---

## 6. Applying & Empirically Verifying All 4 Patches on `light-sdk v0.4.7`

See [`README.md`](./README.md) for the complete patch index and copy-paste commands to apply all 4 patches cleanly onto unmodified `light-sdk v0.4.7` (`f42dc89`) via `git am` (or apply `0003-pr3` standalone for [`lightphone/light-sdk#420`](https://github.com/lightphone/light-sdk/issues/420)) and execute the full JVM verification suite (`:plugin:test :sdk:shared:test :sdk:server:test :sdk:client:test :sdk:emulator:compileDebugKotlin :sdk:emulator:testDebugUnitTest`).
