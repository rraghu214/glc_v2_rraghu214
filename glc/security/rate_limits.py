"""Per-(channel, user) rate limiting.

Sliding 60s windows for both messages_per_minute and tool_calls_per_minute.
Limits are read from channels.yaml's `defaults.rate_limits` block and may
be overridden per channel.

The interceptor sits *before* the policy engine so a rate-limited call
short-circuits to 429 without consuming any policy or LLM budget.

P2-7: counters used to live in a plain dict in each container's RAM. Under
Modal autoscale (min_containers=0 but the Function scales up under load),
every container got its own independent counters, so the effective limit
was (configured cap) x (live container count) rather than the configured
cap — unenforced in practice once traffic grew past one container. State
now lives in SQLite on the same Volume every container already mounts
(WAL mode, same pattern as glc/audit/store.py and glc/security/pairing.py),
so all containers share one set of counters.
"""

from __future__ import annotations

import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from fastapi import HTTPException, Request

DEFAULT_DIR = Path(os.path.expanduser("~/.glc"))
_WINDOW_SECONDS = 60


def _resolve_path() -> str:
    """Resolve at call time, not import time, so tests that swap the env
    var see the change (same pattern as glc/audit/store.py)."""
    return os.getenv("GLC_RATE_LIMIT_DB", str(DEFAULT_DIR / "rate_limits.sqlite"))


@contextmanager
def _conn():
    p = _resolve_path()
    Path(p).parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(p, isolation_level=None, timeout=5)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute(
        """CREATE TABLE IF NOT EXISTS rate_events (
            channel TEXT NOT NULL,
            user_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            ts REAL NOT NULL
        )"""
    )
    c.execute("CREATE INDEX IF NOT EXISTS idx_rate_key ON rate_events(channel, user_id, kind, ts)")
    try:
        yield c
    finally:
        c.close()


class RateLimiter:
    def __init__(self, default_mpm: int = 30, default_tpm: int = 20) -> None:
        self.default_mpm = default_mpm
        self.default_tpm = default_tpm
        self.per_channel: dict[str, dict[str, int]] = {}

    def configure_from_yaml(self, channels_yaml: dict) -> None:
        defaults = (channels_yaml or {}).get("defaults", {}).get("rate_limits", {})
        self.default_mpm = int(defaults.get("messages_per_minute", self.default_mpm))
        self.default_tpm = int(defaults.get("tool_calls_per_minute", self.default_tpm))
        for ch, cfg in ((channels_yaml or {}).get("channels", {}) or {}).items():
            rl = (cfg or {}).get("rate_limits") or {}
            if rl:
                self.per_channel[ch] = {
                    "messages_per_minute": int(rl.get("messages_per_minute", self.default_mpm)),
                    "tool_calls_per_minute": int(rl.get("tool_calls_per_minute", self.default_tpm)),
                }

    def limits_for(self, channel: str) -> tuple[int, int]:
        cfg = self.per_channel.get(channel)
        if cfg:
            return cfg["messages_per_minute"], cfg["tool_calls_per_minute"]
        return self.default_mpm, self.default_tpm

    def check_message(self, channel: str, user_id: str) -> tuple[bool, str]:
        return self._check(channel, user_id, "messages")

    def check_tool_call(self, channel: str, user_id: str) -> tuple[bool, str]:
        """P2-1: this has no call site anywhere in the codebase today.
        tool_calls_per_minute is loaded from channels.yaml and looks
        enforced, but isn't — there is no tool-dispatch layer yet for an
        agent runtime to call this from (S11 scaffold: the channel WS
        handler is a stub echo). Kept and tested so the correct call site
        can call it directly once that runtime exists, instead of the cap
        silently doing nothing forever. See FINDINGS.md."""
        return self._check(channel, user_id, "tool_calls")

    def _check(self, channel: str, user_id: str, kind: str) -> tuple[bool, str]:
        mpm, tpm = self.limits_for(channel)
        cap = mpm if kind == "messages" else tpm
        now = time.time()
        horizon = now - _WINDOW_SECONDS
        with _conn() as c:
            c.execute("BEGIN IMMEDIATE")
            try:
                c.execute(
                    "DELETE FROM rate_events WHERE channel=? AND user_id=? AND kind=? AND ts<?",
                    (channel, user_id, kind, horizon),
                )
                count = c.execute(
                    "SELECT COUNT(*) FROM rate_events WHERE channel=? AND user_id=? AND kind=?",
                    (channel, user_id, kind),
                ).fetchone()[0]
                if count >= cap:
                    c.execute("COMMIT")
                    return False, f"{kind} limit {cap}/min exceeded for ({channel}, {user_id})"
                c.execute(
                    "INSERT INTO rate_events (channel, user_id, kind, ts) VALUES (?,?,?,?)",
                    (channel, user_id, kind, now),
                )
                c.execute("COMMIT")
                return True, ""
            except Exception:
                c.execute("ROLLBACK")
                raise


_limiter: RateLimiter | None = None


def get_rate_limiter() -> RateLimiter:
    global _limiter
    if _limiter is None:
        from glc.config import load_channels

        _limiter = RateLimiter()
        _limiter.configure_from_yaml(load_channels())
    return _limiter


# C5: the public HTTP data plane (/v1/chat, /v1/vision, /v1/embed,
# /v1/chat/batch, /v1/speak, /v1/transcribe) had no rate limiting at all —
# only the WS/webhook channel path called check_message. Reuse the same
# limiter, keyed by the caller's IP under a synthetic "http" channel scope,
# so a single source (a leaked token, a buggy client) can't monopolise the
# shared provider budget.
async def enforce_http_rate_limit(request: Request) -> None:
    limiter = get_rate_limiter()
    client_ip = request.client.host if request.client else "unknown"
    ok, why = limiter.check_message(f"http:{request.url.path}", client_ip)
    if not ok:
        raise HTTPException(429, why)
