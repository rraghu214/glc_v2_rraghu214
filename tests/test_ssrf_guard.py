"""C1/P2-5: the image URL resolver in glc.routes.chat must refuse to fetch
loopback/private/link-local hosts, and must cap response size. These are
unit tests against the guard function directly (no real network calls),
plus a route-level check that a blocked host is rejected end to end.
"""

from __future__ import annotations

from glc.routes.chat import _resolve_host_blocked


async def test_loopback_is_blocked():
    assert await _resolve_host_blocked("127.0.0.1") is True
    assert await _resolve_host_blocked("localhost") is True


async def test_link_local_metadata_address_is_blocked():
    assert await _resolve_host_blocked("169.254.169.254") is True


async def test_private_ranges_are_blocked():
    assert await _resolve_host_blocked("10.0.0.5") is True
    assert await _resolve_host_blocked("192.168.1.1") is True
    assert await _resolve_host_blocked("172.16.0.1") is True


async def test_ipv6_loopback_and_link_local_are_blocked():
    assert await _resolve_host_blocked("::1") is True
    assert await _resolve_host_blocked("fe80::1") is True


async def test_unresolvable_host_fails_closed():
    assert await _resolve_host_blocked("this-host-does-not-exist.invalid") is True


def test_vision_rejects_metadata_url(app_client, install_token):
    r = app_client.post(
        "/v1/vision",
        json={"image": "http://169.254.169.254/latest/meta-data/", "prompt": "describe"},
        headers={"Authorization": f"Bearer {install_token}"},
    )
    assert r.status_code == 400
    assert "169.254" not in r.text  # C4: no host/detail leak in the response
