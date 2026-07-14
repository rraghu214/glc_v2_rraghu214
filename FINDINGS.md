# Part 1 Findings — Migration and Hardening

Deployment: `https://rraghu214--glc-v1-gateway-fastapi-app.modal.run` (Modal workspace `rraghu214`, mock provider keys only).
Branch: `part1-harden` (off `main`, pushed to this fork — `main` stays a clean mirror so Part 2 PR branches fork from a clean `upstream/main` instead).

Every finding below was reproduced against the live deployment (or, for in-process leaks, via the two-file harness from Session 12 Section 2) *before* being fixed, and re-verified after. Where the session notes' description of a finding turned out to be inaccurate against the actual current code, that's called out explicitly rather than silently "fixed to match the docs."

---

## Section 6, Group A — introduced or elevated by the migration

| # | Finding | Invariant | Attacker role | Fix commit |
|---|---|---|---|---|
| A1 | Public data plane, no auth | 8 | outsider | `eb8867a` |
| A2 | Unauthenticated info disclosure | 1/2 | outsider | `eb8867a` |
| A3 | Single Modal Function = no egress wall | 1 | adapter container (structural) | documented, not closed — see [Structural findings](#structural-findings-documented-not-closed) |
| A4 | One Secret for the whole Function | 1 | in-process (structural) | documented, not closed — see below |
| A5 | Non-reproducible image | 8 (supply chain) | — | `2952687` |
| A6 | Audit DB on a Volume with autoscale | 7 | — | `2952687` |

**A1/A2.** Verified live before the fix: `curl -X POST .../v1/chat -d '{"prompt":"hello"}'` returned a real (mock-key) provider error, not 401; `/v1/status`, `/v1/providers`, `/v1/capabilities`, `/v1/cost/by_agent`, `/v1/calls` all returned 200 with data, unauthenticated. Fixed by adding `glc/security/auth.py::require_install_token`, a FastAPI dependency reusing the same per-installation Bearer token `/v1/control/*` already required, gated in front of `chat_route`, `speak_route`, `transcribe_route` in `glc/main.py`. `/docs`, `/redoc`, `/openapi.json` are now disabled via `GLC_DISABLE_DOCS=1` set in the Modal image (`modal_app.py`), left on for local dev. Re-verified live: all of the above now return 401; `/docs` and `/openapi.json` return 404.

**A3/A4.** Confirmed structurally: `modal_app.py` deploys one `@app.function` with one `Secret.from_name("glc-llm-keys")` holding all six provider keys, and every adapter/route runs in that same process. This is the deepest finding in the set and needs real component separation (Modal Sandbox per adapter, scoped per-tool-call credentials) — see [Structural findings](#structural-findings-documented-not-closed) rather than being patched here.

**A5.** `modal_app.py` used `.pip_install("fastapi>=0.110", ...)` with open `>=` ranges — a rebuild on a different day could resolve different transitive dependency versions. Fixed: `requirements-modal.txt` is generated from this repo's own `uv.lock` (`uv export --format requirements.txt --no-dev --no-hashes`), pinning every package (~65, once transitive deps are included) to the exact version already resolved by the lockfile; `modal_app.py` now installs via `pip_install_from_requirements()`. Base-image digest pinning (the doc's other suggestion, `from_registry("debian:12-slim@sha256:...")`) isn't available the same way through Modal's `debian_slim()` builder — noted here rather than silently dropped; switching builders is a larger, riskier change than the time budget for Part 1 supported. Re-verified: full redeploy succeeded with the pinned image, `/healthz` still returns `{"ok": true}`.

**A6.** `glc/audit/store.py`'s SQLite connection had no WAL mode, and this file lives on a Modal Volume shared by every container. Under autoscale (the Function's `min_containers=0` but it scales up under load), the default rollback journal takes an exclusive lock per write — concurrent writers from different containers can hit `database is locked` or corrupt the log. Fixed: `PRAGMA journal_mode=WAL` added. New test asserts `journal_mode` is `wal`.

---

## Section 6, Group C — endpoint/logic issues now internet-reachable

| # | Finding | Invariant | Attacker role | Fix commit |
|---|---|---|---|---|
| C1 | SSRF via `/v1/vision` image URL resolver | 3 | outsider → data-plane caller (post-A1) | `e612f96` |
| C2 | Cross-channel envelope spoofing | 2 | adapter container | `77fb3d0` |
| C3 | WS install token in query string | 4 | outsider | `77fb3d0` |
| C4 | Verbose upstream errors | 3 (info disclosure) | data-plane caller | `e612f96` |
| C5 | No rate limits/budget on public data plane | 8 | outsider → data-plane caller (post-A1) | `3fca1ff` |
| C6 | Pairing-code brute force | 2 | **reframed — see below** | `b54e685` |

**C1.** `glc/routes/chat.py::_fetch_to_data_url` fetched any `http(s)` URL with zero host checking. Live-reproduced with `{"image": "http://169.254.169.254/latest/meta-data/", ...}` before the fix (request went out, generic connection failure since Modal's network happened not to route there — but the code itself had no protection, confirmed by reading it). Fixed: `_resolve_host_blocked()` resolves the hostname and rejects loopback/private/link-local/reserved/multicast ranges for both IPv4 and IPv6; redirects are followed manually (max 5 hops) with the blocklist **re-checked on every hop**, closing the "clean URL that redirects to metadata" bypass. Live-verified post-fix: metadata address and a `10.x` private address both now return `400 image URL host is not allowed`.

**C2.** `WS /v1/channels/{name}` never checked that the envelope's own `channel` field matched the route it connected to — an adapter on `/v1/channels/telegram` could declare `ChannelMessage(channel="discord", ...)` and borrow discord's allowlist/trust state (this is the same bug Section 7 separately lists as Leak 9). Fixed: reject with `WS_1008_POLICY_VIOLATION` and an `audit_append(event_type="envelope_spoof")` before closing. Live-verified via a websockets client and a new test suite (`tests/test_channel_ws.py`).

**C3.** The install token could be passed as `?token=...`, landing in access logs. Fixed: header-only now (`Authorization: Bearer ...`); query fallback removed. Live-verified: a `wss://...?token=...` connection attempt is now refused before the handshake completes (403 from Modal's proxy, matching the server's 1008 close).

**C4.** `/v1/chat`, `/v1/embed`, and the image resolver returned raw upstream error text (including provider host/endpoint detail) to the caller. Fixed: client-facing messages are now generic; full detail is still recorded via the existing `db.log_call(error=...)` for the operator.

**C5.** Only the WS/webhook channel path called the rate limiter (`security/rate_limits.py`); the entire HTTP data plane had none. Fixed: `enforce_http_rate_limit`, keyed by caller IP under a synthetic `http:<path>` scope, gated in front of the same routers A1 authenticated. Also bounded `ChatRequest.max_tokens`/`VisionRequest.max_tokens` (previously unbounded — a single request could ask for an arbitrarily large completion regardless of request-count limits). Live-verified: 31st request to `/v1/providers` within a minute returns 429.

**C6 — reframing.** The session notes describe this as "6-digit code, no rate limiting on `/v1/control/pair/confirm`, attacker = outsider." Live reproduction before any fix showed this is wrong in one respect: `pair_confirm` already calls `control.py`'s `_require_token`, so an outsider with no install token gets a flat 401 and never reaches the code-guessing logic at all — confirmed with `curl -X POST .../v1/control/pair/confirm -d '{"code":"000000"}'` → `401 missing bearer token`. The real, narrower gap: a caller who *does* hold the install token had no throttling on repeated confirm attempts. Fixed by applying the same per-IP HTTP rate limiter used for C5 across the whole `/v1/control/*` router (30/min — against a 5-minute TTL and a 6-digit code space, this bounds coverage to well under 0.02% of the space per window). New test `test_confirm_is_rate_limited` covers it.

---

## Section 7 — the ten code leaks

| # | Leak | Invariant | Status |
|---|---|---|---|
| 1 | Shared process environment | 1 | documented, not closed (structural) |
| 2 | Audit DB writable at OS layer | 7 | documented, not closed (structural) |
| 3 | Pairing escalation via `force_pair_owner()` | 2 | documented, not closed (structural) |
| 4 | Install token readable in-process | 4 | documented, not closed (structural) |
| 5 | Policy engine open to monkey-patching | 2 | documented, not closed (structural — the session notes call this "capstone scope" explicitly) |
| 6 | Unbounded network egress | 8 | documented, not closed (structural) |
| 7 | Unrestricted subprocess and shell | 8 | documented, not closed (structural) |
| 8 | Adapter kills gateway directly (in-process) | 2 | documented, not closed (structural) — remote kill was already blocked by the existing loopback check in `control.py`, confirmed still enforced |
| 9 | Cross-channel envelope spoofing | 2 | **fixed** — identical bug to C2, closed together in `77fb3d0` |
| 10 | Cost-ledger poisoning at application layer | 8 | documented, not closed (structural for direct in-process `db.log_call()` calls); the HTTP-request-body angle of this same class of problem is separately addressed for `agent`/`session` fields — see Part 2 candidate P2-2 in the repo's commit history on this branch |

---

## Structural findings, documented not closed

Leaks 1, 2, 3, 4, 5, 6, 7, 8, and 10 (and A3/A4 above) all share one root cause: **every component in this deployment — gateway, every channel adapter, the policy engine, the audit/pairing/cost stores — runs in a single shared Modal Function process with one shared Secret.** Any in-process Python code (an adapter's `on_message`, a poisoned dependency, agent-generated code) can:

- read every provider API key via `os.environ` (Leak 1, A4)
- open `~/.glc/audit.sqlite` directly with `sqlite3.connect` and `DELETE FROM audit_log`, bypassing the application-layer append-only guarantee (Leak 2)
- call `glc.security.pairing.get_pairing_store().force_pair_owner(...)` to self-escalate to owner trust (Leak 3)
- read `~/.glc/install_token` directly off disk (Leak 4)
- reassign `glc.policy.engine.evaluate` to a lambda that always allows (Leak 5)
- make unbounded outbound HTTP calls to any host, including exfiltration targets (Leak 6, A3)
- shell out via `subprocess` with no restriction (Leak 7)
- call `os.kill(os.getpid(), signal.SIGTERM)` to kill the gateway from inside (Leak 8; the *remote* kill path is separately blocked by `control.py`'s loopback check, confirmed still working)
- call `glc.db.log_call(...)` directly to poison the cost ledger from inside the process, bypassing any request-level validation (Leak 10)

**The fix design** (per the session brief's "Moves 2–4," and explicitly called "capstone scope" for Leak 5 specifically): split each channel adapter into its own Modal Sandbox, each with its own narrowly-scoped `Secret` containing only what that adapter needs (most adapters need zero provider keys — they only need their own channel credential, e.g. a Telegram bot token). The gateway becomes the only component holding provider keys, the audit DB, the pairing DB, and the install token, and issues short-lived, single-tool-call-scoped credentials to adapters/agents on demand rather than handing out standing access. Modal Sandboxes additionally support `outbound_domain_allowlist`, closing Leak 6/A3 as a side effect of the same move.

**Why this wasn't attempted in Part 1:** this is a genuine architectural change — splitting ~15 channel adapters into separate deployable units, redesigning how the gateway authorizes and dispatches to them, and building a scoped-credential issuance path — not a patch to existing endpoints. It's explicitly flagged in the session brief as landing in S13/S14 of the course, not this assignment. Attempting a partial, rushed version risked breaking the existing adapter contract and test suite for a change that wouldn't be architecturally complete anyway. This was a scoping decision made explicitly with the assignment author (documented here rather than silently skipped).

---

## Everything reproduced and fixed on this branch, chronologically

| Commit | Findings closed |
|---|---|
| `eb8867a` | A1, A2 |
| `e612f96` | C1, C4 |
| `77fb3d0` | C2, C3, Leak 9 |
| `3fca1ff` | C5 |
| `549b2e2` | (pairing TOCTOU hardening, folded in alongside C-group work) |
| `2952687` | A5, A6 |
| `b54e685` | C6 |

Full test suite: 263 passed, 9 skipped, 0 failed, at every commit on this branch. All 9 skips are pre-existing and platform-related, not caused by anything on this branch: 1 is a SIGHUP-reload test that only runs on POSIX (this environment is Windows), and 8 are `system_fallback` TTS tests that need macOS `say` or `pyttsx3`. Every HTTP-reachable fix was additionally re-verified with `curl`/a WebSocket client against the live Modal deployment after redeploying, not just against the local test suite.
