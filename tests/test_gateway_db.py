"""glc/db.py — the calls/cost ledger. P2-8 (WAL for multi-container
writers, matching audit/store.py) and P2-10 (path resolved at call time,
not import time)."""

from __future__ import annotations

from glc import db


def test_journal_mode_is_wal():
    with db.conn() as c:
        mode = c.execute("PRAGMA journal_mode").fetchone()[0]
    assert mode.lower() == "wal"


def test_log_call_and_recent_round_trip():
    db.init()
    db.log_call(provider="gemini", model="g", input_tokens=10, output_tokens=5, status="ok")
    rows = db.recent(limit=1)
    assert rows[0]["provider"] == "gemini"


def test_path_resolves_at_call_time(monkeypatch, tmp_path):
    """P2-10: swapping GLC_GATEWAY_DB after import must take effect on the
    next call, not be frozen at whatever value existed at import time."""
    alt = tmp_path / "alt-gateway.sqlite"
    monkeypatch.setenv("GLC_GATEWAY_DB", str(alt))
    db.init()
    db.log_call(provider="x", model="m", status="ok")
    assert alt.exists()
