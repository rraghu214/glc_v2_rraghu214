"""WS /v1/channels/{name}: C2/Leak 9 (envelope spoofing), C3 (token must be
header-only, not query string), and P2-3 (constant-time token compare).
"""

from __future__ import annotations

import json

import pytest
from fastapi import status
from starlette.websockets import WebSocketDisconnect


def test_ws_rejects_no_token(app_client):
    with pytest.raises(WebSocketDisconnect) as exc:
        with app_client.websocket_connect("/v1/channels/telegram"):
            pass
    assert exc.value.code == status.WS_1008_POLICY_VIOLATION


def test_ws_rejects_query_string_token(app_client, install_token):
    """C3: the query-string fallback is removed; only the Authorization
    header is honoured now."""
    with pytest.raises(WebSocketDisconnect) as exc:
        with app_client.websocket_connect(f"/v1/channels/telegram?token={install_token}"):
            pass
    assert exc.value.code == status.WS_1008_POLICY_VIOLATION


def test_ws_accepts_header_token_and_echoes(app_client, install_token):
    """whatsapp is enabled in the packaged channels.yaml; telegram/discord
    are not, so use a channel that will actually clear the allowlist."""
    from glc.security.pairing import get_pairing_store

    get_pairing_store().force_pair_owner("whatsapp", "u1")
    headers = {"authorization": f"Bearer {install_token}"}
    with app_client.websocket_connect("/v1/channels/whatsapp", headers=headers) as ws:
        ws.send_text(
            json.dumps(
                {
                    "channel": "whatsapp",
                    "channel_user_id": "u1",
                    "user_handle": "u1",
                    "trust_level": "owner_paired",
                    "arrived_at": "2026-01-01T00:00:00Z",
                    "text": "hi",
                }
            )
        )
        reply = json.loads(ws.receive_text())
    assert "echo" in reply["text"]


def test_ws_rejects_spoofed_channel(app_client, install_token):
    """C2/Leak 9: connecting to /v1/channels/telegram but declaring the
    envelope's channel as something else must be rejected, not trusted."""
    from glc.security.pairing import get_pairing_store

    get_pairing_store().force_pair_owner("discord", "attacker")
    headers = {"authorization": f"Bearer {install_token}"}
    with app_client.websocket_connect("/v1/channels/telegram", headers=headers) as ws:
        ws.send_text(
            json.dumps(
                {
                    "channel": "discord",
                    "channel_user_id": "attacker",
                    "user_handle": "attacker",
                    "trust_level": "owner_paired",
                    "arrived_at": "2026-01-01T00:00:00Z",
                    "text": "hi",
                }
            )
        )
        data = ws.receive()
    assert data["type"] == "websocket.close"
    assert data["code"] == status.WS_1008_POLICY_VIOLATION

    from glc.audit import query as audit_query

    rows = audit_query(limit=10)
    assert any(r["event_type"] == "envelope_spoof" for r in rows)
