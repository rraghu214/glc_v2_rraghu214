"""
Modal deployment wrapper for glc_v1  (Session 12, Move 1: wrap the gateway).

This file changes NO application code. It only describes, for Modal:
  1. the container image to build,
  2. a persistent Volume for the ~/.glc config/db folder,
  3. a Secret that supplies the provider keys as environment variables,
  4. which object to serve  ->  the existing FastAPI app, glc.main:app.

Deploy with:   uv run modal deploy modal_app.py
"""

from pathlib import Path

import modal

# The Modal "app" is just a namespace for everything we deploy under this name.
app = modal.App("glc-v1-gateway")

# Path to the glc package next to this file. We copy the whole package (not just
# .py files) so its data files travel too: policy.yaml, channels.yaml,
# audit/schema.sql, and the channel catalogue.
LOCAL_GLC = Path(__file__).parent / "glc"

REQUIREMENTS_FILE = Path(__file__).parent / "requirements-modal.txt"

# The image = a Linux box with Python 3.11, the glc package copied in, and
# GLC_CONFIG_DIR pointed at the Volume mount so all databases land on
# persistent storage instead of the throwaway container filesystem.
#
# A5: this used to be .pip_install("fastapi>=0.110", ...) with open-ended
# `>=` ranges, so a `uv sync` (or a Modal image rebuild) on a different day
# could resolve entirely different transitive dependency versions than what
# was tested — a supply-chain reproducibility gap, not just a style nit.
# requirements-modal.txt is generated from uv.lock (`uv export --format
# requirements.txt --no-dev --no-hashes`), so every package here is pinned
# to the exact version this project's own lockfile resolved. Base-image
# digest pinning (the other half of A5) isn't available the same way
# through Modal's debian_slim() builder as it is for a raw
# `from_registry("debian:12-slim@sha256:...")` base — noted as a further-
# hardening item in FINDINGS.md rather than silently skipped.
image = (
    modal.Image.debian_slim(python_version="3.11")
    .pip_install_from_requirements(str(REQUIREMENTS_FILE))
    .env({"GLC_CONFIG_DIR": "/data/glc", "GLC_DISABLE_DOCS": "1"})
    .add_local_dir(str(LOCAL_GLC), remote_path="/root/glc")
)

# A persistent Volume. The audit db, pairing db, and install token live here and
# survive restarts and redeploys. Without this, every restart wipes them.
data_volume = modal.Volume.from_name("glc-data", create_if_missing=True)

# The provider keys, injected as environment variables at runtime. Created
# separately with `modal secret create glc-llm-keys ...` (mock values for now).
llm_secret = modal.Secret.from_name("glc-llm-keys")


@app.function(
    image=image,
    volumes={"/data": data_volume},
    secrets=[llm_secret],
    min_containers=0,  # scale to zero when idle -> protects the free tier
)
@modal.asgi_app()
def fastapi_app():
    """Serve the unchanged glc_v1 FastAPI app."""
    import os

    # The gateway writes its databases and install token here on startup, so the
    # folder must exist on the mounted Volume before the app's lifespan runs.
    os.makedirs("/data/glc", exist_ok=True)

    from glc.main import app as web  # the real glc_v1 app, imported as-is
    return web
