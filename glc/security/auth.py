"""Install-token authentication for the public data plane.

Session 12 finding A1/A2: /v1/chat, /v1/vision, /v1/embed, /v1/chat/batch,
/v1/speak, /v1/transcribe, and the info-disclosure endpoints (/v1/status,
/v1/providers, /v1/capabilities, /v1/cost/by_agent, /v1/calls, /v1/routers,
/v1/embedders) were reachable by anyone with the URL, with no check at all.
This reuses the same per-installation Bearer token already used by
/v1/control/* and WS /v1/channels/{name}, so there is one credential and one
place (glc.config.get_or_create_install_token) that mints it.
"""

from __future__ import annotations

import hmac

from fastapi import Header, HTTPException

from glc.config import get_or_create_install_token


async def require_install_token(authorization: str | None = Header(default=None)) -> None:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "missing bearer token (Authorization: Bearer <install_token>)")
    presented = authorization.removeprefix("Bearer ").strip()
    expected = get_or_create_install_token()
    if not hmac.compare_digest(presented, expected):
        raise HTTPException(403, "install token mismatch")
