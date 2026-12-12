"""Dual-server TLS 1.3 entrypoint for `acs-kds-msrp`.

Runs BOTH:
  - HTTPS FastAPI control plane on `8443/tcp` (TLS 1.3)
  - RFC 4975 MSRP Focus & Store-and-Forward on `2855/tcp` (TLS 1.3)
inside one shared asyncio event loop so MSRP offline frames land directly in `/mailbox/drain`.
"""

from __future__ import annotations

import asyncio
import logging
import os
import ssl

import uvicorn

from app import app
from msrp_focus import MsrpFocusServer
from store import STATE

logger = logging.getLogger("acs-kds-msrp.runner")


async def main() -> None:
    certfile = os.environ.get("TLS_CERT_FILE", "/certs/server-fullchain.crt")
    keyfile = os.environ.get("TLS_KEY_FILE", "/certs/server.key")
    https_port = int(os.environ.get("LAB_ACS_PORT", "8443"))
    msrp_port = int(os.environ.get("LAB_MSRP_PORT", "2855"))
    strict_tls13 = os.environ.get("STRICT_TLS13", "1") != "0"

    msrp_focus = MsrpFocusServer(
        store=STATE,
        host="0.0.0.0",
        port=msrp_port,
        certfile=certfile,
        keyfile=keyfile,
    )
    await msrp_focus.start()

    uv_config = uvicorn.Config(
        app=app,
        host="0.0.0.0",
        port=https_port,
        ssl_certfile=certfile,
        ssl_keyfile=keyfile,
        log_level=os.environ.get("LOG_LEVEL", "info").lower(),
    )
    uv_config.load()
    if strict_tls13 and getattr(uv_config, "ssl", None) is not None:
        uv_config.ssl.minimum_version = ssl.TLSVersion.TLSv1_3

    server = uvicorn.Server(uv_config)
    logger.info("HTTPS ACS/KDS/FT server starting on 0.0.0.0:%d (strict_tls13=%s)", https_port, strict_tls13)
    try:
        await server.serve()
    finally:
        await msrp_focus.stop()


if __name__ == "__main__":
    asyncio.run(main())
