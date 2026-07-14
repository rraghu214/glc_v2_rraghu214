"""C5 (no rate limit / no budget on the public HTTP data plane) and P2-6
(uncapped batch fan-out)."""

from __future__ import annotations

from glc.security.rate_limits import get_rate_limiter


def _auth(install_token):
    return {"Authorization": f"Bearer {install_token}"}


def test_http_data_plane_is_rate_limited(app_client, install_token):
    limiter = get_rate_limiter()
    limiter.default_mpm = 2  # tight cap so the test doesn't need 30+ requests
    h = _auth(install_token)
    r1 = app_client.get("/v1/providers", headers=h)
    r2 = app_client.get("/v1/providers", headers=h)
    r3 = app_client.get("/v1/providers", headers=h)
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r3.status_code == 429


def test_max_tokens_is_bounded(app_client, install_token):
    r = app_client.post(
        "/v1/chat", json={"prompt": "hi", "max_tokens": 999_999_999}, headers=_auth(install_token)
    )
    assert r.status_code == 422


def test_batch_max_concurrency_is_bounded(app_client, install_token):
    r = app_client.post(
        "/v1/chat/batch",
        json={"calls": [{"prompt": "hi"}], "max_concurrency": 500},
        headers=_auth(install_token),
    )
    assert r.status_code == 422


def test_batch_calls_length_is_bounded(app_client, install_token):
    r = app_client.post(
        "/v1/chat/batch",
        json={"calls": [{"prompt": "hi"}] * 101},
        headers=_auth(install_token),
    )
    assert r.status_code == 422


def test_agent_and_session_are_validated(app_client, install_token):
    """P2-2: agent/session used to be fully free-form and were written
    straight into the cost ledger with no validation."""
    r = app_client.post(
        "/v1/chat",
        json={"prompt": "hi", "session": "x" * 500},
        headers=_auth(install_token),
    )
    assert r.status_code == 422

    r = app_client.post(
        "/v1/chat",
        json={"prompt": "hi", "agent": "not a valid label; DROP TABLE calls;"},
        headers=_auth(install_token),
    )
    assert r.status_code == 422
