# syntax=docker/dockerfile:1.7
# ── build: resolve dependencies with uv into a self-contained virtualenv ──────
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS build
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=0
WORKDIR /app
# Dependencies first, so source edits don't invalidate this layer.
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --no-install-project
COPY README.md ./
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --no-editable

# ── webapp: build Argus, the unified front end (../web, the "webapp-src" context) ──
FROM node:22.12.0-bookworm-slim AS webapp
WORKDIR /web
COPY --from=webapp-src package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY --from=webapp-src . .
RUN npm run build

# ── trivy: static binary for in-app unified SAST/SCA/secret scans ─────────────
FROM aquasec/trivy:0.77.0 AS trivy-bin

# ── runtime: slim image, non-root, no build tools ─────────────────────────────
FROM python:3.12-slim-bookworm AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system app && useradd --system --gid app --home-dir /app --shell /usr/sbin/nologin app
COPY --from=trivy-bin /usr/local/bin/trivy /usr/local/bin/trivy
# Isolated venv for semgrep placed before app layers so code/lockfile edits reuse this cache.
RUN python -m venv /opt/semgrep-venv \
 && /opt/semgrep-venv/bin/pip install --no-cache-dir --default-timeout=120 --retries=5 semgrep
WORKDIR /app
COPY --from=build --chown=app:app /app/.venv /app/.venv
COPY --chown=app:app alembic.ini ./
COPY --chown=app:app migrations ./migrations
COPY --chown=app:app config ./config
# Argus static files, served at /app (Settings.web_dist defaults to ./webapp).
COPY --from=webapp --chown=app:app /web/dist ./webapp
# Raw feed archive + persistent Trivy DB cache (kept off tmpfs to save RAM) + opt-in AED lab CA dir.
RUN mkdir -p /app/data /var/cache/trivy/tmp /var/lib/aed/ca && chown -R app:app /app/data /var/cache/trivy /var/lib/aed
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER app
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"]
CMD ["uvicorn", "threatlens.api.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
