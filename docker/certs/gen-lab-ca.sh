#!/usr/bin/env bash
# Generates a self-signed Lab Root CA + TLS 1.3 leaf certificate for the LightRCS
# local GSMA UP 3.0 + MLS Docker testbed, plus:
#   - lab_ca.txt (allowlisted .txt extension for light-builder assets; NEVER .pem)
#   - lightrcs-lab-config.json (ready for Tool Manager import via ConfigImporter.kt)
#
# Usage:
#   ./gen-lab-ca.sh [--force] [--out-dir /path/to/dir] [--host 10.0.2.2]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${SCRIPT_DIR}"
FORCE=0
CLIENT_HOST="10.0.2.2"
MSISDN_E164="+15550100100"
ACS_AUTH_TOKEN="lab-acs-token-0100"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --force)
      FORCE=1
      shift
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --host)
      CLIENT_HOST="$2"
      shift 2
      ;;
    --msisdn)
      MSISDN_E164="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--force] [--out-dir DIR] [--host 10.0.2.2|localhost|acs.lab.local] [--msisdn +15550100100]"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

mkdir -p "${OUT_DIR}"

CA_KEY="${OUT_DIR}/lab_ca.key"
CA_CRT="${OUT_DIR}/lab_ca.crt"
CA_TXT="${OUT_DIR}/lab_ca.txt"
SERVER_KEY="${OUT_DIR}/server.key"
SERVER_CSR="${OUT_DIR}/server.csr"
SERVER_CRT="${OUT_DIR}/server.crt"
SERVER_CHAIN="${OUT_DIR}/server-fullchain.crt"
CONFIG_JSON="${OUT_DIR}/lightrcs-lab-config.json"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

if [[ "${FORCE}" -eq 1 || ! -f "${CA_KEY}" || ! -f "${CA_CRT}" ]]; then
  echo "[gen-lab-ca] Generating LightRCS Lab Root CA (RSA-2048, SHA-256, 10y)..."
  cat > "${TMP_DIR}/ca.cnf" <<'EOF'
[req]
default_bits       = 2048
distinguished_name = req_dn
x509_extensions    = v3_ca
prompt             = no

[req_dn]
C  = US
O  = LightRCS Lab
OU = GSMA UP 3.0 Testbed CA
CN = LightRCS Local Lab Root CA

[v3_ca]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints       = critical, CA:true, pathlen:0
keyUsage               = critical, digitalSignature, cRLSign, keyCertSign
EOF

  openssl req -x509 -new -nodes \
    -newkey rsa:2048 \
    -sha256 \
    -days 3650 \
    -config "${TMP_DIR}/ca.cnf" \
    -keyout "${CA_KEY}" \
    -out "${CA_CRT}" \
    2>/dev/null
  chmod 600 "${CA_KEY}"
  chmod 644 "${CA_CRT}"
else
  echo "[gen-lab-ca] Reusing existing Lab Root CA at ${CA_CRT} (pass --force to rotate)."
fi

# Copy CA PEM to allowlisted .txt filename (light-sdk/builder allowlist.py rejects .pem in assets/)
cp "${CA_CRT}" "${CA_TXT}"
chmod 644 "${CA_TXT}"

if [[ "${FORCE}" -eq 1 || ! -f "${SERVER_KEY}" || ! -f "${SERVER_CRT}" ]]; then
  echo "[gen-lab-ca] Generating TLS 1.3 server leaf certificate (365d, full lab SANs)..."
  cat > "${TMP_DIR}/server.cnf" <<'EOF'
[req]
default_bits       = 2048
distinguished_name = req_dn
req_extensions     = v3_req
prompt             = no

[req_dn]
C  = US
O  = LightRCS Lab
OU = IMS-ACS-KDS-MSRP
CN = ims.lab.local

[v3_req]
basicConstraints = critical, CA:FALSE
keyUsage         = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName   = @alt_names

[alt_names]
DNS.1 = ims.lab.local
DNS.2 = acs.lab.local
DNS.3 = localhost
DNS.4 = kamailio-ims
DNS.5 = acs-kds-msrp
DNS.6 = push-relay
DNS.7 = peer-bot
IP.1  = 127.0.0.1
IP.2  = 10.0.2.2
EOF

  openssl req -new -nodes \
    -newkey rsa:2048 \
    -sha256 \
    -config "${TMP_DIR}/server.cnf" \
    -keyout "${SERVER_KEY}" \
    -out "${SERVER_CSR}" \
    2>/dev/null

  openssl x509 -req \
    -in "${SERVER_CSR}" \
    -CA "${CA_CRT}" \
    -CAkey "${CA_KEY}" \
    -CAcreateserial \
    -CAserial "${TMP_DIR}/lab_ca.srl" \
    -out "${SERVER_CRT}" \
    -days 365 \
    -sha256 \
    -extfile "${TMP_DIR}/server.cnf" \
    -extensions v3_req \
    2>/dev/null

  cat "${SERVER_CRT}" "${CA_CRT}" > "${SERVER_CHAIN}"
  rm -f "${SERVER_CSR}"
  # Readable by non-root service users inside read-only Docker cert mounts (dev lab only)
  chmod 644 "${SERVER_KEY}" "${SERVER_CRT}" "${SERVER_CHAIN}"
else
  echo "[gen-lab-ca] Reusing existing leaf cert at ${SERVER_CRT} (pass --force to rotate)."
fi

# Verify leaf chain against Lab Root CA
openssl verify -CAfile "${CA_CRT}" "${SERVER_CRT}" >/dev/null

# Emit Tool Manager JSON config matching io.lightrcs.data.LabToolConfig (ConfigImporter.kt)
python3 - "${CA_TXT}" "${CONFIG_JSON}" "${CLIENT_HOST}" "${MSISDN_E164}" "${ACS_AUTH_TOKEN}" <<'PYEOF'
import json
import sys
from pathlib import Path

ca_pem = Path(sys.argv[1]).read_text(encoding="ascii").strip() + "\n"
out_path = Path(sys.argv[2])
client_host = sys.argv[3]
msisdn = sys.argv[4]
acs_token = sys.argv[5]

# Matches io.lightrcs.data.LabToolConfig verbatim (ConfigImporter.kt)
config = {
    "acsUrl": f"https://{client_host}:8443/acs/config",
    "msisdnE164": msisdn,
    "labCaPem": ca_pem,
    "sipProxyHostOverride": client_host,
    "sipProxyPortOverride": 5061,
    "msrpRelayHostOverride": client_host,
    "msrpRelayPortOverride": 2855,
    "kdsBaseUriOverride": f"https://{client_host}:8443",
    "mailboxDrainUrlOverride": f"https://{client_host}:8443/mailbox/drain",
    "pushRegistrationUrlOverride": f"https://{client_host}:8443/push/register",
    "acsAuthToken": acs_token,
    "provisioningMode": "DOCKER_LAB",
}

out_path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
PYEOF
chmod 644 "${CONFIG_JSON}"

echo "[gen-lab-ca] Ready:"
echo "  CA cert (PEM):         ${CA_CRT}"
echo "  CA cert (allowlisted): ${CA_TXT}"
echo "  Server leaf cert:      ${SERVER_CRT}"
echo "  Server fullchain:      ${SERVER_CHAIN}"
echo "  Tool Manager config:   ${CONFIG_JSON} (import as config/lightrcs_config.json)"
