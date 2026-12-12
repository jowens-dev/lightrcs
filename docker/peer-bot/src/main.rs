//! LightRCS Independent Rust RFC 9420 MLS Reference Peer Bot (`peer-bot`).
//!
//! Acts as a clean-room cross-implementation interop oracle for `BouncyCastleMlsEngine`
//! (RFC 9420 CipherSuite `0x0001` `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` + `BasicCredential`):
//!   - Operates as an **offline-mailbox-draining peer** for `sip:+15550100200@ims.lab.local`
//!     (intentionally does NOT SIP `REGISTER` into Kamailio `usrloc` since it runs no inbound
//!     SIP TLS server — Kamailio routes incoming pager `MESSAGE`s cleanly to `/mailbox/drain`
//!     without a `483 Too Many Hops` relay loop, while `peer-bot` sends outbound SIP/TLS
//!     Digest-authenticated `MESSAGE`s and IMDN receipts directly through `kamailio-ims:5061`)
//!   - Uploads fresh RFC 9420 `0x0001` KeyPackages to `acs-kds-msrp:8443/kds/v1/keypackages`
//!   - Joins incoming MLS Welcomes, decrypts `message/mls` 1:1 & 3-party group messages,
//!     sends encrypted auto-replies, and returns RFC 5438 IMDN `delivered`/`displayed` receipts
//!   - Exposes a local HTTP control API (`8086/tcp`) so `smoke-test.sh` can drive deterministic E2E tests

use std::collections::HashMap;
use std::io::BufReader;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::State,
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use md5::{Digest, Md5};
use mls_rs::{
    client_builder::{BaseConfig, WithCryptoProvider, WithIdentityProvider},
    group::ReceivedMessage,
    identity::{
        basic::{BasicCredential, BasicIdentityProvider},
        SigningIdentity,
    },
    CipherSuite, CipherSuiteProvider, Client, CryptoProvider, ExtensionList, Group, MlsMessage,
};
use mls_rs_crypto_rustcrypto::RustCryptoProvider;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

const CIPHER_SUITE: CipherSuite = CipherSuite::CURVE25519_AES128; // 0x0001
const CIPHER_SUITE_ID: u16 = 0x0001;

type BotMlsConfig = WithIdentityProvider<
    BasicIdentityProvider,
    WithCryptoProvider<RustCryptoProvider, BaseConfig>,
>;

#[derive(Clone)]
struct BotEnv {
    sip_uri: String,
    sip_user: String,
    sip_password: String,
    home_domain: String,
    kamailio_host: String,
    kamailio_port: u16,
    acs_base_url: String,
    msrp_host: String,
    msrp_port: u16,
    ca_cert_path: String,
    control_port: u16,
    charlie_sip_uri: String,
}

impl BotEnv {
    fn from_env() -> Self {
        Self {
            sip_uri: std::env::var("BOT_SIP_URI")
                .unwrap_or_else(|_| "sip:+15550100200@ims.lab.local".to_string()),
            sip_user: std::env::var("BOT_SIP_USER").unwrap_or_else(|_| "+15550100200".to_string()),
            sip_password: std::env::var("BOT_SIP_PASSWORD")
                .unwrap_or_else(|_| "lab-rcs-pass-200".to_string()),
            home_domain: std::env::var("LAB_HOME_DOMAIN")
                .unwrap_or_else(|_| "ims.lab.local".to_string()),
            kamailio_host: std::env::var("KAMAILIO_HOST")
                .unwrap_or_else(|_| "kamailio-ims".to_string()),
            kamailio_port: std::env::var("KAMAILIO_PORT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(5061),
            acs_base_url: std::env::var("ACS_BASE_URL")
                .unwrap_or_else(|_| "https://acs-kds-msrp:8443".to_string()),
            msrp_host: std::env::var("MSRP_HOST").unwrap_or_else(|_| "acs-kds-msrp".to_string()),
            msrp_port: std::env::var("MSRP_PORT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(2855),
            ca_cert_path: std::env::var("LAB_CA_CERT")
                .unwrap_or_else(|_| "/certs/lab_ca.crt".to_string()),
            control_port: std::env::var("BOT_CONTROL_PORT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(8086),
            charlie_sip_uri: std::env::var("CHARLIE_SIP_URI")
                .unwrap_or_else(|_| "sip:+15550100300@ims.lab.local".to_string()),
        }
    }
}

#[derive(Clone, Serialize)]
struct ReceivedRecord {
    message_id: String,
    sender_sip_uri: String,
    group_id_hex: Option<String>,
    content_type: String,
    plaintext_preview: String,
    epoch: Option<u64>,
}

struct BotState {
    env: BotEnv,
    http: reqwest::Client,
    tls_connector: TlsConnector,
    mls_client: Client<BotMlsConfig>,
    charlie_client: Client<BotMlsConfig>,
    groups: HashMap<String, Group<BotMlsConfig>>,
    sip_registered: bool,
    key_packages_uploaded: usize,
    received_messages: Vec<ReceivedRecord>,
    sent_imdns: Vec<String>,
}

fn build_mls_client(sip_uri: &str) -> Result<Client<BotMlsConfig>, String> {
    let crypto_provider = RustCryptoProvider::default();
    let cs_provider = crypto_provider
        .cipher_suite_provider(CIPHER_SUITE)
        .ok_or_else(|| "CipherSuite 0x0001 unavailable".to_string())?;
    let (secret_key, public_key) = cs_provider
        .signature_key_generate()
        .map_err(|e| format!("Ed25519 keygen failed: {e:?}"))?;
    let credential = BasicCredential::new(sip_uri.as_bytes().to_vec());
    let signing_identity = SigningIdentity::new(credential.into_credential(), public_key);

    Ok(Client::builder()
        .crypto_provider(crypto_provider)
        .identity_provider(BasicIdentityProvider::new())
        .signing_identity(signing_identity, secret_key, CIPHER_SUITE)
        .build())
}

fn load_tls_connector(ca_path: &str) -> Result<TlsConnector, String> {
    let pem_bytes =
        std::fs::read(ca_path).map_err(|e| format!("Failed to read CA {ca_path}: {e}"))?;
    let mut reader = BufReader::new(pem_bytes.as_slice());
    let mut roots = RootCertStore::empty();
    for cert_res in rustls_pemfile::certs(&mut reader) {
        let cert = cert_res.map_err(|e| format!("Invalid CA cert PEM: {e}"))?;
        roots
            .add(cert)
            .map_err(|e| format!("Failed adding root CA: {e}"))?;
    }
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

fn build_http_client(ca_path: &str) -> Result<reqwest::Client, String> {
    let pem_bytes =
        std::fs::read(ca_path).map_err(|e| format!("Failed to read CA {ca_path}: {e}"))?;
    let cert = reqwest::Certificate::from_pem(&pem_bytes)
        .map_err(|e| format!("Failed parsing reqwest CA cert: {e}"))?;
    reqwest::Client::builder()
        .add_root_certificate(cert)
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| format!("Failed building reqwest client: {e}"))
}

// ---------------------------------------------------------------------------
// RFC 3862 CPIM + RFC 5438 IMDN + BouncyCastleMlsEngine inner MIME framing
// ---------------------------------------------------------------------------

fn encode_mls_inner_mime(content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!("Content-Type: {content_type}\r\n\r\n").into_bytes();
    out.extend_from_slice(body);
    out
}

fn decode_mls_inner_mime(raw: &[u8]) -> (String, Vec<u8>) {
    let prefix = b"content-type:";
    if raw.len() > prefix.len() + 4 && raw[..prefix.len()].eq_ignore_ascii_case(prefix) {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let ct = String::from_utf8_lossy(&raw[prefix.len()..pos])
                .trim()
                .to_string();
            return (ct, raw[pos + 4..].to_vec());
        }
    }
    ("text/plain".to_string(), raw.to_vec())
}

fn encode_cpim(
    from_uri: &str,
    to_uris: &[String],
    message_id: &str,
    inner_content_type: &str,
    body: &[u8],
    request_imdn: bool,
) -> Vec<u8> {
    let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let mut hdr = format!("From: <{from_uri}>\r\n");
    for to in to_uris {
        hdr.push_str(&format!("To: <{to}>\r\n"));
    }
    hdr.push_str(&format!("DateTime: {now}\r\n"));
    hdr.push_str("NS: imdn <urn:ietf:params:imdn>\r\n");
    hdr.push_str(&format!("imdn.Message-ID: {message_id}\r\n"));
    if request_imdn {
        hdr.push_str("imdn.Disposition-Notification: positive-delivery, display\r\n");
    }
    hdr.push_str("\r\n");
    hdr.push_str(&format!("Content-Type: {inner_content_type}\r\n"));
    hdr.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));

    let mut out = hdr.into_bytes();
    out.extend_from_slice(body);
    out
}

fn encode_imdn_xml(target_message_id: &str, kind: &str) -> String {
    let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let block = match kind {
        "displayed" => "<display-notification><status><displayed/></status></display-notification>",
        "failed" => "<delivery-notification><status><failed/></status></delivery-notification>",
        _ => "<delivery-notification><status><delivered/></status></delivery-notification>",
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<imdn xmlns=\"urn:ietf:params:xml:ns:imdn\">\
<message-id>{target_message_id}</message-id>\
<datetime>{now}</datetime>{block}</imdn>"
    )
}

// ---------------------------------------------------------------------------
// SIP/TLS Client (RFC 3261 REGISTER & Pager MESSAGE + RFC 2617 MD5 Digest)
// ---------------------------------------------------------------------------

fn md5_hex(s: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(s.as_bytes());
    hex::encode(hasher.finalize())
}

fn extract_digest_param(header: &str, key: &str) -> Option<String> {
    let pattern = format!("{key}=");
    let idx = header.find(&pattern)?;
    let rest = &header[idx + pattern.len()..];
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        Some(stripped[..end].to_string())
    } else {
        let end = rest.find(|c| c == ',' || c == ' ' || c == '\r').unwrap_or(rest.len());
        Some(rest[..end].to_string())
    }
}

fn compute_digest_header(
    is_proxy: bool,
    method: &str,
    uri: &str,
    username: &str,
    password: &str,
    realm: &str,
    nonce: &str,
) -> String {
    let ha1 = md5_hex(&format!("{username}:{realm}:{password}"));
    let ha2 = md5_hex(&format!("{method}:{uri}"));
    let response = md5_hex(&format!("{ha1}:{nonce}:{ha2}"));
    let hdr_name = if is_proxy {
        "Proxy-Authorization"
    } else {
        "Authorization"
    };
    format!(
        "{hdr_name}: Digest username=\"{username}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{uri}\", response=\"{response}\", algorithm=MD5\r\n"
    )
}

async fn send_sip_tls_request(
    env: &BotEnv,
    connector: &TlsConnector,
    method: &str,
    req_uri: &str,
    to_uri: &str,
    extra_headers: &str,
    body: &[u8],
) -> Result<(u16, String), String> {
    let tcp = TcpStream::connect((env.kamailio_host.as_str(), env.kamailio_port))
        .await
        .map_err(|e| format!("SIP TCP connect failed: {e}"))?;
    let sni = ServerName::try_from(env.kamailio_host.clone())
        .map_err(|e| format!("Invalid SIP SNI: {e}"))?;
    let mut tls = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| format!("SIP TLS handshake failed: {e}"))?;

    let call_id = format!("{}@{}", Uuid::new_v4().simple(), env.home_domain);
    let from_tag = Uuid::new_v4().simple().to_string()[..10].to_string();

    let build_msg = |cseq: u32, auth_line: &str| -> Vec<u8> {
        let branch = format!("z9hG4bK{}", &Uuid::new_v4().simple().to_string()[..12]);
        let head = format!(
            "{method} {req_uri} SIP/2.0\r\n\
Via: SIP/2.0/TLS peer-bot:5061;branch={branch}\r\n\
Max-Forwards: 70\r\n\
From: <{from}>;tag={from_tag}\r\n\
To: <{to_uri}>\r\n\
Call-ID: {call_id}\r\n\
CSeq: {cseq} {method}\r\n\
Contact: <sip:{user}@peer-bot:5061;transport=tls>\r\n\
{auth_line}{extra_headers}Content-Length: {len}\r\n\r\n",
            from = env.sip_uri,
            user = env.sip_user,
            len = body.len(),
        );
        let mut out = head.into_bytes();
        out.extend_from_slice(body);
        out
    };

    let req1 = build_msg(1, "");
    tls.write_all(&req1)
        .await
        .map_err(|e| format!("SIP write failed: {e}"))?;
    tls.flush().await.ok();

    let mut buf = vec![0u8; 8192];
    let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf))
        .await
        .map_err(|_| "SIP read timeout".to_string())?
        .map_err(|e| format!("SIP read failed: {e}"))?;
    let resp1 = String::from_utf8_lossy(&buf[..n]).to_string();
    let code1 = parse_sip_status(&resp1).unwrap_or(500);

    if code1 != 401 && code1 != 407 {
        return Ok((code1, resp1));
    }

    let is_proxy = code1 == 407;
    let challenge_hdr = resp1
        .lines()
        .find(|l| {
            let ll = l.to_ascii_lowercase();
            ll.starts_with("www-authenticate:") || ll.starts_with("proxy-authenticate:")
        })
        .ok_or_else(|| "Missing Digest Authenticate header in 401/407".to_string())?;
    let realm = extract_digest_param(challenge_hdr, "realm")
        .unwrap_or_else(|| env.home_domain.clone());
    let nonce = extract_digest_param(challenge_hdr, "nonce")
        .ok_or_else(|| "Missing nonce in Digest challenge".to_string())?;

    let auth_line = compute_digest_header(
        is_proxy,
        method,
        req_uri,
        &env.sip_user,
        &env.sip_password,
        &realm,
        &nonce,
    );
    let req2 = build_msg(2, &auth_line);
    tls.write_all(&req2)
        .await
        .map_err(|e| format!("SIP auth write failed: {e}"))?;
    tls.flush().await.ok();

    let n2 = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf))
        .await
        .map_err(|_| "SIP auth read timeout".to_string())?
        .map_err(|e| format!("SIP auth read failed: {e}"))?;
    let resp2 = String::from_utf8_lossy(&buf[..n2]).to_string();
    let code2 = parse_sip_status(&resp2).unwrap_or(500);
    Ok((code2, resp2))
}

fn parse_sip_status(resp: &str) -> Option<u16> {
    let first = resp.lines().next()?;
    let mut parts = first.split_whitespace();
    let _ver = parts.next()?;
    parts.next()?.parse::<u16>().ok()
}

// ---------------------------------------------------------------------------
// MSRP/TLS 1.3 Client (RFC 4975 chunked SEND to acs-kds-msrp:2855)
// ---------------------------------------------------------------------------

async fn send_msrp_tls(
    env: &BotEnv,
    connector: &TlsConnector,
    session_token: &str,
    message_id: &str,
    content_type: &str,
    payload: &[u8],
    extra_recipient_header: Option<&str>,
) -> Result<usize, String> {
    let tcp = TcpStream::connect((env.msrp_host.as_str(), env.msrp_port))
        .await
        .map_err(|e| format!("MSRP TCP connect failed: {e}"))?;
    let sni = ServerName::try_from(env.msrp_host.clone())
        .map_err(|e| format!("Invalid MSRP SNI: {e}"))?;
    let mut tls = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| format!("MSRP TLS handshake failed: {e}"))?;

    let to_path = format!("msrps://{}:{}/{};tcp", env.msrp_host, env.msrp_port, session_token);
    let from_path = format!(
        "msrps://{}:{}/{};tcp",
        env.home_domain,
        env.msrp_port,
        env.sip_user.trim_start_matches('+')
    );
    let total = payload.len();
    let chunk_size = 2048usize;
    let mut offset = 0usize;
    let mut chunks_sent = 0usize;

    while offset < total || (total == 0 && chunks_sent == 0) {
        let end = (offset + chunk_size).min(total);
        let slice = &payload[offset..end];
        let tx_id = Uuid::new_v4().simple().to_string()[..12].to_string();
        let flag = if end == total { '$' } else { '+' };
        let byte_range = if total == 0 {
            "1-0/0".to_string()
        } else {
            format!("{}-{}/{}", offset + 1, end, total)
        };
        let extra = extra_recipient_header
            .map(|r| format!("X-LightRCS-Recipient: {r}\r\n"))
            .unwrap_or_default();
        let head = format!(
            "MSRP {tx_id} SEND\r\n\
To-Path: {to_path}\r\n\
From-Path: {from_path}\r\n\
Message-ID: {message_id}\r\n\
Byte-Range: {byte_range}\r\n\
X-LightRCS-SIP-URI: {}\r\n\
{extra}Content-Type: {content_type}\r\n\r\n",
            env.sip_uri
        );
        let tail = format!("\r\n-------{tx_id}{flag}\r\n");

        tls.write_all(head.as_bytes())
            .await
            .map_err(|e| format!("MSRP write head failed: {e}"))?;
        tls.write_all(slice)
            .await
            .map_err(|e| format!("MSRP write body failed: {e}"))?;
        tls.write_all(tail.as_bytes())
            .await
            .map_err(|e| format!("MSRP write tail failed: {e}"))?;
        tls.flush().await.ok();

        let mut resp_buf = vec![0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut resp_buf))
            .await
            .map_err(|_| "MSRP response timeout".to_string())?
            .map_err(|e| format!("MSRP response read failed: {e}"))?;
        let resp_txt = String::from_utf8_lossy(&resp_buf[..n]);
        if !resp_txt.contains(" 200 ") {
            return Err(format!("Unexpected MSRP response: {resp_txt}"));
        }

        chunks_sent += 1;
        offset = end;
        if total == 0 {
            break;
        }
    }
    Ok(chunks_sent)
}

// ---------------------------------------------------------------------------
// KDS Client Helpers (Matches KdsClient.kt JSON contracts verbatim)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct KdsUploadReq {
    #[serde(rename = "sipUri")]
    sip_uri: String,
    #[serde(rename = "cipherSuite")]
    cipher_suite: u16,
    #[serde(rename = "keyPackagesBase64")]
    key_packages_base64: Vec<String>,
}

#[derive(Deserialize)]
struct KdsFetchKpResp {
    #[serde(rename = "keyPackageBase64")]
    key_package_base64: String,
}

#[derive(Serialize)]
struct KdsPostWelcomeReq {
    #[serde(rename = "groupIdHex")]
    group_id_hex: String,
    epoch: u64,
    era: u64,
    #[serde(rename = "senderSipUri")]
    sender_sip_uri: String,
    #[serde(rename = "recipientSipUris")]
    recipient_sip_uris: Vec<String>,
    #[serde(rename = "welcomeBase64")]
    welcome_base64: String,
    #[serde(rename = "commitBase64", skip_serializing_if = "Option::is_none")]
    commit_base64: Option<String>,
}

#[derive(Deserialize)]
struct KdsPendingWelcomeDto {
    #[serde(rename = "groupIdHex")]
    group_id_hex: String,
    #[serde(rename = "welcomeBase64")]
    welcome_base64: String,
}

#[derive(Deserialize)]
struct KdsWelcomesResp {
    welcomes: Vec<KdsPendingWelcomeDto>,
}

#[derive(Deserialize)]
struct MailboxItemDto {
    #[serde(rename = "messageId")]
    message_id: String,
    #[serde(rename = "contributionId")]
    contribution_id: String,
    #[serde(rename = "senderSipUri")]
    sender_sip_uri: String,
    #[serde(rename = "contentType")]
    content_type: String,
    #[serde(rename = "payloadBase64")]
    payload_base64: String,
}

#[derive(Deserialize)]
struct MailboxDrainDto {
    items: Vec<MailboxItemDto>,
}

async fn upload_key_packages_for(
    http: &reqwest::Client,
    acs_base_url: &str,
    client: &Client<BotMlsConfig>,
    sip_uri: &str,
    count: usize,
) -> Result<usize, String> {
    let mut encoded = Vec::with_capacity(count);
    for _ in 0..count {
        let kp_msg = client
            .generate_key_package_message(ExtensionList::default(), ExtensionList::default(), None)
            .map_err(|e| format!("KeyPackage gen failed: {e:?}"))?;
        let wire = kp_msg
            .to_bytes()
            .map_err(|e| format!("KeyPackage encode failed: {e:?}"))?;
        encoded.push(B64.encode(wire));
    }
    let url = format!("{}/kds/v1/keypackages", acs_base_url.trim_end_matches('/'));
    let resp = http
        .post(&url)
        .json(&KdsUploadReq {
            sip_uri: sip_uri.to_string(),
            cipher_suite: CIPHER_SUITE_ID,
            key_packages_base64: encoded,
        })
        .send()
        .await
        .map_err(|e| format!("KDS upload HTTP error: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("KDS upload returned HTTP {}", resp.status()));
    }
    Ok(count)
}

// ---------------------------------------------------------------------------
// Background Polling Loop (Offline-Mailbox-Draining Peer: KDS Welcomes + Mailbox Replies)
// ---------------------------------------------------------------------------
// NOTE (CRITICAL-2): `peer-bot` intentionally does NOT send SIP REGISTER into Kamailio
// `usrloc` because it does not run an inbound SIP/TLS server. Leaving it unregistered in
// `usrloc` lets Kamailio cleanly buffer inbound pager MESSAGEs via `msilo` + `/internal/msilo-hook`
// into `/mailbox/drain` (avoiding a `483 Too Many Hops` Contact self-loop), while `peer-bot`
// still sends outbound MD5 Digest-authenticated SIP/TLS MESSAGEs and IMDN receipts.

async fn run_background_loop(shared: Arc<Mutex<BotState>>) {
    loop {
        let (env, http) = {
            let st = shared.lock().await;
            (st.env.clone(), st.http.clone())
        };

        // 1. Drain any pending MLS Welcomes from KDS and join groups automatically
        let welcomes_url = format!(
            "{}/kds/v1/groups/welcomes/{}",
            env.acs_base_url.trim_end_matches('/'),
            env.sip_uri
        );
        if let Ok(resp) = http.get(&welcomes_url).send().await {
            if let Ok(parsed) = resp.json::<KdsWelcomesResp>().await {
                for w in parsed.welcomes {
                    if let Ok(raw) = B64.decode(&w.welcome_base64) {
                        if let Ok(msg) = MlsMessage::from_bytes(&raw) {
                            let mut st = shared.lock().await;
                            match st.mls_client.join_group(None, &msg, None) {
                                Ok((group, _)) => {
                                    let gid_hex = hex::encode(group.group_id());
                                    eprintln!(
                                        "[peer-bot] Joined MLS group {} (epoch={})",
                                        gid_hex,
                                        group.current_epoch()
                                    );
                                    st.groups.insert(gid_hex, group);
                                }
                                Err(e) => {
                                    eprintln!(
                                        "[peer-bot] Failed joining Welcome for {}: {:?}",
                                        w.group_id_hex, e
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. Drain mailbox for peer-bot -> decrypt MLS / plain messages -> send IMDN + auto-reply
        let drain_url = format!(
            "{}/mailbox/drain?impu={}&ack=true",
            env.acs_base_url.trim_end_matches('/'),
            env.sip_uri
        );
        if let Ok(resp) = http.get(&drain_url).send().await {
            if let Ok(drained) = resp.json::<MailboxDrainDto>().await {
                for item in drained.items {
                    handle_inbound_mailbox_item(&shared, item).await;
                }
            }
        }

        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn handle_inbound_mailbox_item(shared: &Arc<Mutex<BotState>>, item: MailboxItemDto) {
    let raw = match B64.decode(&item.payload_base64) {
        Ok(b) => b,
        Err(_) => return,
    };
    let (inner_ct, inner_body) = if item.content_type.to_ascii_lowercase().starts_with("message/cpim") {
        extract_cpim_inner(&raw).unwrap_or_else(|| (item.content_type.clone(), raw.clone()))
    } else {
        (item.content_type.clone(), raw.clone())
    };

    let (env, tls_connector, maybe_reply_wire) = {
        let mut st = shared.lock().await;
        let mut reply_payload: Option<(String, Vec<u8>)> = None;

        if inner_ct.to_ascii_lowercase().starts_with("message/mls") {
            if let Ok(mls_msg) = MlsMessage::from_bytes(&inner_body) {
                if let Some(gid_bytes) = mls_msg.group_id() {
                    let gid_hex = hex::encode(gid_bytes);
                    if let Some(group) = st.groups.get_mut(&gid_hex) {
                        if let Ok(processed) = group.process_incoming_message(mls_msg) {
                            match processed {
                                ReceivedMessage::ApplicationMessage(app) => {
                                    let (mime, body) = decode_mls_inner_mime(app.data());
                                    let text = String::from_utf8_lossy(&body).to_string();
                                    let epoch = group.current_epoch();
                                    let reply_text = format!("[peer-bot rust-mls ack] {text}");
                                    let reply_inner =
                                        encode_mls_inner_mime("text/plain", reply_text.as_bytes());
                                    if let Ok(enc) =
                                        group.encrypt_application_message(&reply_inner, vec![])
                                    {
                                        if let Ok(wire) = enc.to_bytes() {
                                            reply_payload = Some((gid_hex.clone(), wire));
                                        }
                                    }
                                    st.received_messages.push(ReceivedRecord {
                                        message_id: item.message_id.clone(),
                                        sender_sip_uri: item.sender_sip_uri.clone(),
                                        group_id_hex: Some(gid_hex),
                                        content_type: mime,
                                        plaintext_preview: text,
                                        epoch: Some(epoch),
                                    });
                                }
                                ReceivedMessage::Commit(_) => {
                                    eprintln!(
                                        "[peer-bot] Applied MLS Commit for group {} -> epoch={}",
                                        gid_hex,
                                        group.current_epoch()
                                    );
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        } else {
            let text = String::from_utf8_lossy(&inner_body).to_string();
            st.received_messages.push(ReceivedRecord {
                message_id: item.message_id.clone(),
                sender_sip_uri: item.sender_sip_uri.clone(),
                group_id_hex: None,
                content_type: inner_ct,
                plaintext_preview: text,
                epoch: None,
            });
        }

        (st.env.clone(), st.tls_connector.clone(), reply_payload)
    };

    // Send IMDN delivered + displayed receipts back to sender
    if !item.sender_sip_uri.is_empty() && item.sender_sip_uri != env.sip_uri {
        for kind in ["delivered", "displayed"] {
            let xml = encode_imdn_xml(&item.message_id, kind);
            let cpim = encode_cpim(
                &env.sip_uri,
                &[item.sender_sip_uri.clone()],
                &Uuid::new_v4().to_string(),
                "message/imdn+xml",
                xml.as_bytes(),
                false,
            );
            let hdrs = format!(
                "Content-Type: message/cpim\r\nContribution-ID: {}\r\n",
                item.contribution_id
            );
            if send_sip_tls_request(
                &env,
                &tls_connector,
                "MESSAGE",
                &item.sender_sip_uri,
                &item.sender_sip_uri,
                &hdrs,
                &cpim,
            )
            .await
            .is_ok()
            {
                let mut st = shared.lock().await;
                st.sent_imdns.push(format!("{kind}:{}", item.message_id));
            }
        }
    }

    // Send encrypted MLS reply if decrypted an ApplicationMessage
    if let Some((gid_hex, mls_wire)) = maybe_reply_wire {
        let reply_msg_id = Uuid::new_v4().to_string();
        let cpim = encode_cpim(
            &env.sip_uri,
            &[item.sender_sip_uri.clone()],
            &reply_msg_id,
            "message/mls",
            &mls_wire,
            true,
        );
        if cpim.len() <= 1300 {
            let hdrs = format!(
                "Content-Type: message/cpim\r\nContribution-ID: {}\r\n",
                item.contribution_id
            );
            let _ = send_sip_tls_request(
                &env,
                &tls_connector,
                "MESSAGE",
                &item.sender_sip_uri,
                &item.sender_sip_uri,
                &hdrs,
                &cpim,
            )
            .await;
        } else {
            let _ = send_msrp_tls(
                &env,
                &tls_connector,
                &gid_hex,
                &reply_msg_id,
                "message/cpim",
                &cpim,
                Some(&item.sender_sip_uri),
            )
            .await;
        }
    }
}

fn extract_cpim_inner(raw: &[u8]) -> Option<(String, Vec<u8>)> {
    let outer_sep = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let inner_start = outer_sep + 4;
    let rel_inner_sep = raw[inner_start..]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")?;
    let inner_hdr = String::from_utf8_lossy(&raw[inner_start..inner_start + rel_inner_sep]);
    let mut ct = "application/octet-stream".to_string();
    for line in inner_hdr.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-type") {
                ct = v.trim().to_string();
            }
        }
    }
    let body = raw[inner_start + rel_inner_sep + 4..].to_vec();
    Some((ct, body))
}

// ---------------------------------------------------------------------------
// Local Smoke-Test Control HTTP Endpoints (8086/tcp)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct HealthResp {
    status: &'static str,
    #[serde(rename = "sipUri")]
    sip_uri: String,
    #[serde(rename = "sipRegistered")]
    sip_registered: bool,
    #[serde(rename = "inboundMode")]
    inbound_mode: &'static str,
    #[serde(rename = "cipherSuite")]
    cipher_suite: &'static str,
    #[serde(rename = "keyPackagesUploaded")]
    key_packages_uploaded: usize,
    #[serde(rename = "activeGroups")]
    active_groups: usize,
}

async fn api_health(State(shared): State<Arc<Mutex<BotState>>>) -> Json<HealthResp> {
    let st = shared.lock().await;
    Json(HealthResp {
        status: "ok",
        sip_uri: st.env.sip_uri.clone(),
        sip_registered: st.sip_registered,
        inbound_mode: "mailbox-drain",
        cipher_suite: "0x0001",
        key_packages_uploaded: st.key_packages_uploaded,
        active_groups: st.groups.len(),
    })
}

async fn api_state(State(shared): State<Arc<Mutex<BotState>>>) -> Json<serde_json::Value> {
    let st = shared.lock().await;
    let groups: Vec<serde_json::Value> = st
        .groups
        .iter()
        .map(|(gid, g)| {
            serde_json::json!({
                "groupIdHex": gid,
                "epoch": g.current_epoch(),
                "memberCount": g.roster().members().len(),
            })
        })
        .collect();
    Json(serde_json::json!({
        "sipUri": st.env.sip_uri,
        "sipRegistered": st.sip_registered,
        "groups": groups,
        "receivedMessages": st.received_messages,
        "sentImdns": st.sent_imdns,
    }))
}

#[derive(Deserialize)]
struct SendPagerReq {
    #[serde(rename = "toSipUri")]
    to_sip_uri: String,
    text: String,
    #[serde(rename = "contributionId")]
    contribution_id: Option<String>,
}

async fn api_send_pager(
    State(shared): State<Arc<Mutex<BotState>>>,
    Json(req): Json<SendPagerReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let (env, tls_connector) = {
        let st = shared.lock().await;
        (st.env.clone(), st.tls_connector.clone())
    };
    let msg_id = Uuid::new_v4().to_string();
    let contrib = req.contribution_id.unwrap_or_else(|| msg_id.clone());
    let cpim = encode_cpim(
        &env.sip_uri,
        &[req.to_sip_uri.clone()],
        &msg_id,
        "text/plain",
        req.text.as_bytes(),
        true,
    );
    let hdrs = format!("Content-Type: message/cpim\r\nContribution-ID: {contrib}\r\n");
    let (code, _) = send_sip_tls_request(
        &env,
        &tls_connector,
        "MESSAGE",
        &req.to_sip_uri,
        &req.to_sip_uri,
        &hdrs,
        &cpim,
    )
    .await
    .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;

    Ok(Json(serde_json::json!({
        "sent": true,
        "messageId": msg_id,
        "sipStatusCode": code,
        "cpimBytes": cpim.len(),
    })))
}

#[derive(Deserialize)]
struct CreateGroupReq {
    #[serde(rename = "peerSipUris")]
    peer_sip_uris: Vec<String>,
    #[serde(rename = "initialText")]
    initial_text: Option<String>,
    #[serde(rename = "padPayloadBytes")]
    pad_payload_bytes: Option<usize>,
}

async fn api_create_group_and_send(
    State(shared): State<Arc<Mutex<BotState>>>,
    Json(req): Json<CreateGroupReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    if req.peer_sip_uris.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "peerSipUris must not be empty".to_string()));
    }

    let (env, http, tls_connector) = {
        let st = shared.lock().await;
        (st.env.clone(), st.http.clone(), st.tls_connector.clone())
    };

    // Fetch RFC 9420 KeyPackage for each peer from KDS
    let mut peer_kps = Vec::new();
    for peer in &req.peer_sip_uris {
        let url = format!(
            "{}/kds/v1/keypackages/{}",
            env.acs_base_url.trim_end_matches('/'),
            peer
        );
        let resp = http
            .get(&url)
            .send()
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, format!("KDS fetch failed: {e}")))?;
        if !resp.status().is_success() {
            return Err((
                StatusCode::BAD_GATEWAY,
                format!("KDS returned {} for {peer}", resp.status()),
            ));
        }
        let dto: KdsFetchKpResp = resp
            .json()
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, format!("Invalid KDS JSON: {e}")))?;
        let raw = B64
            .decode(&dto.key_package_base64)
            .map_err(|e| (StatusCode::BAD_GATEWAY, format!("Invalid KP base64: {e}")))?;
        let kp_msg = MlsMessage::from_bytes(&raw)
            .map_err(|e| (StatusCode::BAD_GATEWAY, format!("Invalid MLS KeyPackage: {e:?}")))?;
        peer_kps.push(kp_msg);
    }

    let group_id = Uuid::new_v4().as_bytes().to_vec();
    let gid_hex = hex::encode(&group_id);

    let (welcome_bytes, commit_bytes, app_wire_bytes, epoch) = {
        let mut st = shared.lock().await;
        let mut group = st
            .mls_client
            .create_group_with_id(
                group_id.clone(),
                ExtensionList::default(),
                ExtensionList::default(),
                None,
            )
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("create_group failed: {e:?}")))?;

        let mut builder = group.commit_builder();
        for kp in peer_kps {
            builder = builder
                .add_member(kp)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("add_member failed: {e:?}")))?;
        }
        let commit_out = builder
            .build()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("commit build failed: {e:?}")))?;
        group
            .apply_pending_commit()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("apply commit failed: {e:?}")))?;

        let welcome_wire = commit_out
            .welcome_messages
            .first()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "Missing Welcome".to_string()))?
            .to_bytes()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Welcome encode: {e:?}")))?;
        let commit_wire = commit_out
            .commit_message
            .to_bytes()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Commit encode: {e:?}")))?;

        let mut text = req
            .initial_text
            .unwrap_or_else(|| "Hello from Rust mls-rs peer-bot (suite 0x0001)!".to_string());
        if let Some(pad) = req.pad_payload_bytes {
            if text.len() < pad {
                text.push_str(&".".repeat(pad - text.len()));
            }
        }
        let inner = encode_mls_inner_mime("text/plain", text.as_bytes());
        let app_msg = group
            .encrypt_application_message(&inner, vec![])
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("encrypt failed: {e:?}")))?;
        let app_wire = app_msg
            .to_bytes()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("app encode: {e:?}")))?;
        let ep = group.current_epoch();
        st.groups.insert(gid_hex.clone(), group);
        (welcome_wire, commit_wire, app_wire, ep)
    };

    // Publish Welcome via KDS
    let kds_url = format!(
        "{}/kds/v1/groups/{gid_hex}/welcome",
        env.acs_base_url.trim_end_matches('/')
    );
    let resp = http
        .post(&kds_url)
        .json(&KdsPostWelcomeReq {
            group_id_hex: gid_hex.clone(),
            epoch,
            era: 1,
            sender_sip_uri: env.sip_uri.clone(),
            recipient_sip_uris: req.peer_sip_uris.clone(),
            welcome_base64: B64.encode(&welcome_bytes),
            commit_base64: Some(B64.encode(&commit_bytes)),
        })
        .send()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("KDS welcome POST failed: {e}")))?;
    if !resp.status().is_success() {
        return Err((
            StatusCode::BAD_GATEWAY,
            format!("KDS welcome POST HTTP {}", resp.status()),
        ));
    }

    // Send encrypted MLS application message over session-mode MSRP/TLS 1.3
    let msg_id = Uuid::new_v4().to_string();
    let cpim = encode_cpim(
        &env.sip_uri,
        &req.peer_sip_uris,
        &msg_id,
        "message/mls",
        &app_wire_bytes,
        true,
    );
    let recip_hdr = req.peer_sip_uris.join(",");
    let chunks = send_msrp_tls(
        &env,
        &tls_connector,
        &format!("focus-{gid_hex}"),
        &msg_id,
        "message/cpim",
        &cpim,
        Some(&recip_hdr),
    )
    .await
    .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;

    Ok(Json(serde_json::json!({
        "groupIdHex": gid_hex,
        "epoch": epoch,
        "welcomeBytes": welcome_bytes.len(),
        "commitBytes": commit_bytes.len(),
        "cpimAppBytes": cpim.len(),
        "msrpChunksSent": chunks,
        "messageId": msg_id,
    })))
}

async fn api_mls_selfcheck(
    State(shared): State<Arc<Mutex<BotState>>>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    // Clean-room 3-party RFC 9420 (0x0001) interop & forward-secrecy verification
    let alice = build_mls_client("sip:+15550100100@ims.lab.local")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (bob_kp, charlie_kp) = {
        let st = shared.lock().await;
        let bkp = st
            .mls_client
            .generate_key_package_message(ExtensionList::default(), ExtensionList::default(), None)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?;
        let ckp = st
            .charlie_client
            .generate_key_package_message(ExtensionList::default(), ExtensionList::default(), None)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?;
        (bkp, ckp)
    };

    let gid = b"lightrcs-3party-selfcheck".to_vec();
    let mut alice_grp = alice
        .create_group_with_id(gid, ExtensionList::default(), ExtensionList::default(), None)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?;
    let add_out = alice_grp
        .commit_builder()
        .add_member(bob_kp)
        .and_then(|b| b.add_member(charlie_kp))
        .and_then(|b| b.build())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?;
    alice_grp
        .apply_pending_commit()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?;

    let welcome = &add_out.welcome_messages[0];
    let welcome_len = welcome
        .to_bytes()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?
        .len();

    let (mut bob_grp, mut charlie_grp) = {
        let st = shared.lock().await;
        let (bg, _) = st
            .mls_client
            .join_group(None, welcome, None)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?;
        let (cg, _) = st
            .charlie_client
            .join_group(None, welcome, None)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?;
        (bg, cg)
    };

    // Verify 3-party application message decrypt
    let payload = encode_mls_inner_mime("text/plain", b"hello 3-party group");
    let ct1 = alice_grp
        .encrypt_application_message(&payload, vec![])
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?;
    let ct1_wire = ct1
        .to_bytes()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?;
    let bob_dec = bob_grp
        .process_incoming_message(MlsMessage::from_bytes(&ct1_wire).unwrap())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?;
    let charlie_dec = charlie_grp
        .process_incoming_message(MlsMessage::from_bytes(&ct1_wire).unwrap())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?;
    let both_decrypted = matches!(bob_dec, ReceivedMessage::ApplicationMessage(_))
        && matches!(charlie_dec, ReceivedMessage::ApplicationMessage(_));

    // Remove Charlie (index 2) and assert post-removal forward secrecy!
    let rem_out = alice_grp
        .commit_builder()
        .remove_member(2)
        .and_then(|b| b.build())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?;
    alice_grp
        .apply_pending_commit()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?;
    let rem_wire = rem_out
        .commit_message
        .to_bytes()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?;
    bob_grp
        .process_incoming_message(MlsMessage::from_bytes(&rem_wire).unwrap())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?;

    let secret_after = encode_mls_inner_mime("text/plain", b"post-removal-secret");
    let ct2 = alice_grp
        .encrypt_application_message(&secret_after, vec![])
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?;
    let ct2_wire = ct2
        .to_bytes()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?;

    let bob_post_ok = matches!(
        bob_grp.process_incoming_message(MlsMessage::from_bytes(&ct2_wire).unwrap()),
        Ok(ReceivedMessage::ApplicationMessage(_))
    );
    let charlie_blocked = charlie_grp
        .process_incoming_message(MlsMessage::from_bytes(&ct2_wire).unwrap())
        .is_err();

    Ok(Json(serde_json::json!({
        "cipherSuite": "0x0001",
        "welcomeBytes": welcome_len,
        "threePartyDecryptOk": both_decrypted,
        "postRemovalEpoch": alice_grp.current_epoch(),
        "remainingMembers": bob_grp.roster().members().len(),
        "bobPostRemovalDecryptOk": bob_post_ok,
        "removedCharlieBlocked": charlie_blocked,
    })))
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let env = BotEnv::from_env();
    eprintln!(
        "[peer-bot] Starting independent Rust mls-rs (0x0001) reference peer for {}",
        env.sip_uri
    );

    let tls_connector = load_tls_connector(&env.ca_cert_path)
        .expect("Failed loading lab root CA for TLS 1.3");
    let http =
        build_http_client(&env.ca_cert_path).expect("Failed building HTTPS client with lab CA");
    let mls_client = build_mls_client(&env.sip_uri).expect("Failed initializing Bob MLS client");
    let charlie_client =
        build_mls_client(&env.charlie_sip_uri).expect("Failed initializing Charlie MLS client");

    // Initial KeyPackage batch upload (with brief retry while acs-kds-msrp finishes boot)
    let mut uploaded = 0usize;
    for attempt in 1..=10 {
        match upload_key_packages_for(&http, &env.acs_base_url, &mls_client, &env.sip_uri, 8).await
        {
            Ok(n) => {
                uploaded = n;
                let _ = upload_key_packages_for(
                    &http,
                    &env.acs_base_url,
                    &charlie_client,
                    &env.charlie_sip_uri,
                    4,
                )
                .await;
                eprintln!("[peer-bot] Uploaded {n} RFC 9420 0x0001 KeyPackages to KDS");
                break;
            }
            Err(e) => {
                eprintln!("[peer-bot] KDS upload attempt {attempt}/10 failed: {e}");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }

    let control_port = env.control_port;
    let shared = Arc::new(Mutex::new(BotState {
        env,
        http,
        tls_connector,
        mls_client,
        charlie_client,
        groups: HashMap::new(),
        sip_registered: false,
        key_packages_uploaded: uploaded,
        received_messages: Vec::new(),
        sent_imdns: Vec::new(),
    }));

    let bg_state = shared.clone();
    tokio::spawn(async move {
        run_background_loop(bg_state).await;
    });

    let router = Router::new()
        .route("/health", get(api_health))
        .route("/test/state", get(api_state))
        .route("/test/send-pager", post(api_send_pager))
        .route("/test/create-group-and-send", post(api_create_group_and_send))
        .route("/test/mls-interop-selfcheck", post(api_mls_selfcheck))
        .with_state(shared);

    let bind_addr = format!("0.0.0.0:{control_port}");
    eprintln!("[peer-bot] Control HTTP API listening on http://{bind_addr}");
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .expect("Failed binding peer-bot control port");
    axum::serve(listener, router)
        .await
        .expect("peer-bot control server exited");
}
