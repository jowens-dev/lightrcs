"""Pure-stdlib GSMA RCC.14 `<wap-provisioningdoc>` XML generator.

Matches `io.lightrcs.provisioning.WapProvisioningParser` and
`io.lightrcs.provisioning.OpenAcsProvisioner` verbatim:
  - Uses `<characteristic type="VERS">`, `APPLICATION`, `Public_user_identity_List`,
    `LBO_P-CSCF_Address`, `APP_AUTH`, `SERVICES`, `IM`, `EXT`.
  - Sets `kdsBaseUri` to `https://<acs_host>:8443` (since `KdsClient.kt` appends
    `kds/v1/keypackages` to `baseUrl`).
  - Supports `?disable=1` (`version="0"`, `validity="0"` -> `DisabledByCarrier`).
  - Zero DOCTYPE / custom entities (passes XXE/billion-laughs security checks).
"""

from __future__ import annotations

import secrets
from xml.sax.saxutils import escape

# Default lab subscriber password table matching docker/kamailio/dbtext/subscriber
LAB_SUBSCRIBER_PASSWORDS: dict[str, str] = {
    "+15550100100": "lab-rcs-pass-100",
    "+15550100200": "lab-rcs-pass-200",
    "+15550100300": "lab-rcs-pass-300",
}


def normalize_e164(raw: str | None, default: str = "+15550100100") -> str:
    if not raw or not raw.strip():
        return default
    cleaned = raw.strip()
    if cleaned.startswith("sip:") or cleaned.startswith("sips:"):
        cleaned = cleaned.split(":", 1)[1].split("@", 1)[0]
    if not cleaned.startswith("+") and cleaned.isdigit():
        cleaned = "+" + cleaned
    return cleaned


def _xml_attr(value: str) -> str:
    return escape(value, {'"': "&quot;", "'": "&apos;"})


def build_disabled_wap_xml(version: int = 0) -> str:
    """Builds a GSMA RCC.14 carrier-disabled `<wap-provisioningdoc>` (version <= 0)."""
    if version > 0:
        raise ValueError("Disabled provisioning XML requires version <= 0")
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<wap-provisioningdoc version="1.1">\n'
        '  <characteristic type="VERS">\n'
        f'    <parm name="version" value="{version}"/>\n'
        '    <parm name="validity" value="0"/>\n'
        '  </characteristic>\n'
        '</wap-provisioningdoc>\n'
    )


def build_otp_prompt_wap_xml(retry_after_sec: int = 30) -> str:
    """Builds an informational RCC.14 OTP-required XML body paired with HTTP 202."""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<wap-provisioningdoc version="1.1">\n'
        '  <characteristic type="VERS">\n'
        '    <parm name="version" value="0"/>\n'
        '    <parm name="validity" value="0"/>\n'
        '  </characteristic>\n'
        '  <characteristic type="MSG">\n'
        '    <parm name="title" value="LightRCS Lab OTP Verification"/>\n'
        f'    <parm name="message" value="Submit 6-digit lab OTP (retry after {retry_after_sec}s)"/>\n'
        '  </characteristic>\n'
        '</wap-provisioningdoc>\n'
    )


def build_provisioned_wap_xml(
    msisdn_e164: str = "+15550100100",
    version: int = 1,
    validity_seconds: int = 86400,
    home_domain: str = "ims.lab.local",
    sip_proxy_host: str = "ims.lab.local",
    sip_proxy_port: int = 5061,
    acs_host: str = "acs.lab.local",
    acs_port: int = 8443,
    msrp_relay_host: str = "acs.lab.local",
    msrp_relay_port: int = 2855,
    max_file_size_bytes: int = 104_857_600,
    mls_enabled: bool = True,
    token: str | None = None,
) -> str:
    """Builds a full GSMA RCC.14 + UP 3.0 RCC.16 `<wap-provisioningdoc>` XML."""
    msisdn = normalize_e164(msisdn_e164)
    impu = f"sip:{msisdn}@{home_domain}"
    # Matches docker/kamailio/dbtext/subscriber username column
    impi = msisdn
    sip_pwd = LAB_SUBSCRIBER_PASSWORDS.get(msisdn, "lab-rcs-pass-100")
    ft_pwd = f"lab-ft-{msisdn.lstrip('+')[-4:]}"
    acs_token = token or secrets.token_hex(16)
    base_https = f"https://{acs_host}:{acs_port}"
    max_size_kib = max(1, max_file_size_bytes // 1024)
    mls_flag = "1" if mls_enabled else "0"

    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<wap-provisioningdoc version="1.1">\n'
        '  <characteristic type="VERS">\n'
        f'    <parm name="version" value="{version}"/>\n'
        f'    <parm name="validity" value="{validity_seconds}"/>\n'
        '  </characteristic>\n'
        '  <characteristic type="TOKEN">\n'
        f'    <parm name="token" value="{_xml_attr(acs_token)}"/>\n'
        f'    <parm name="validity" value="{validity_seconds}"/>\n'
        '  </characteristic>\n'
        '  <characteristic type="APPLICATION">\n'
        '    <parm name="AppID" value="ap2001"/>\n'
        '    <parm name="Name" value="IMS"/>\n'
        f'    <parm name="Home_network_domain_name" value="{_xml_attr(home_domain)}"/>\n'
        f'    <parm name="Private_user_identity" value="{_xml_attr(impi)}"/>\n'
        f'    <parm name="msisdn" value="{_xml_attr(msisdn)}"/>\n'
        '    <characteristic type="Public_user_identity_List">\n'
        f'      <parm name="Public_user_identity" value="{_xml_attr(impu)}"/>\n'
        '    </characteristic>\n'
        '    <characteristic type="LBO_P-CSCF_Address">\n'
        f'      <parm name="Address" value="{_xml_attr(sip_proxy_host)}"/>\n'
        '      <parm name="AddressType" value="FQDN"/>\n'
        f'      <parm name="Port" value="{sip_proxy_port}"/>\n'
        '    </characteristic>\n'
        '    <characteristic type="APP_AUTH">\n'
        '      <parm name="AuthType" value="Digest"/>\n'
        f'      <parm name="Realm" value="{_xml_attr(home_domain)}"/>\n'
        f'      <parm name="UserName" value="{_xml_attr(impi)}"/>\n'
        f'      <parm name="UserPwd" value="{_xml_attr(sip_pwd)}"/>\n'
        '    </characteristic>\n'
        '  </characteristic>\n'
        '  <characteristic type="APPLICATION">\n'
        '    <parm name="AppID" value="ap2002"/>\n'
        '    <parm name="Name" value="RCS"/>\n'
        '    <parm name="rcsVolteSingleRegistration" value="0"/>\n'
        '    <characteristic type="SERVICES">\n'
        '      <parm name="ChatAuth" value="1"/>\n'
        '      <parm name="GroupChatAuth" value="1"/>\n'
        '      <parm name="ftAuth" value="1"/>\n'
        '      <parm name="standaloneMsgAuth" value="1"/>\n'
        f'      <parm name="mlsEnabled" value="{mls_flag}"/>\n'
        '    </characteristic>\n'
        '    <characteristic type="IM">\n'
        '      <parm name="imCapAlwaysON" value="1"/>\n'
        '      <parm name="maxSize1to1" value="1300"/>\n'
        '      <parm name="maxSize1toM" value="10485760"/>\n'
        f'      <parm name="ftHttpCSURI" value="{_xml_attr(base_https)}/ft/v1/upload"/>\n'
        f'      <parm name="ftHttpCSUser" value="{_xml_attr(impi)}"/>\n'
        f'      <parm name="ftHttpCSPwd" value="{_xml_attr(ft_pwd)}"/>\n'
        f'      <parm name="MaxSizeFileTr" value="{max_size_kib}"/>\n'
        f'      <parm name="maxFileSizeBytes" value="{max_file_size_bytes}"/>\n'
        f'      <parm name="conf-fcty-uri" value="sip:group-lab@{_xml_attr(home_domain)}"/>\n'
        f'      <parm name="msrpRelayHost" value="{_xml_attr(msrp_relay_host)}"/>\n'
        f'      <parm name="msrpRelayPort" value="{msrp_relay_port}"/>\n'
        '    </characteristic>\n'
        '    <characteristic type="EXT">\n'
        f'      <parm name="kdsBaseUri" value="{_xml_attr(base_https)}"/>\n'
        f'      <parm name="mailboxDrainUrl" value="{_xml_attr(base_https)}/mailbox/drain"/>\n'
        f'      <parm name="pushRegistrationUrl" value="{_xml_attr(base_https)}/push/register"/>\n'
        '      <parm name="mlsCipherSuite" value="0x0001"/>\n'
        f'      <parm name="sipProxyHost" value="{_xml_attr(sip_proxy_host)}"/>\n'
        f'      <parm name="sipProxyPort" value="{sip_proxy_port}"/>\n'
        '    </characteristic>\n'
        '  </characteristic>\n'
        '</wap-provisioningdoc>\n'
    )
