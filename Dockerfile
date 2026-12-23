# SPDX-License-Identifier: AGPL-3.0-or-later
ARG BASE_IMAGE=python:3.12-slim

# ── Stage 1: build isolated virtualenv (git / build tools stay out of runtime) ──
FROM ${BASE_IMAGE} AS builder

ARG BAMBU_LAN_CLI_SPEC="bambu-lan-cli>=0.1.0"
ARG INSTALL_CAMERA="0"
ARG PIP_INDEX_URL=""

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

COPY pyproject.toml README.md LICENSE ./
COPY wheels ./wheels

RUN set -eux; \
    if ! ls ./wheels/*.whl >/dev/null 2>&1 && echo "${BAMBU_LAN_CLI_SPEC}" | grep -q "^git+"; then \
        apt-get update && apt-get install -y --no-install-recommends git ca-certificates; \
        rm -rf /var/lib/apt/lists/*; \
    fi; \
    python3 -m venv /opt/venv

ENV PATH="/opt/venv/bin:$PATH"

RUN set -eux; \
    if [ -n "${PIP_INDEX_URL}" ]; then export PIP_INDEX_URL="${PIP_INDEX_URL}"; fi; \
    pip install --no-cache-dir "setuptools>=77"; \
    if ls ./wheels/*.whl >/dev/null 2>&1; then \
        pip install --no-cache-dir ./wheels/*.whl; \
    else \
        pip install --no-cache-dir "${BAMBU_LAN_CLI_SPEC}"; \
    fi; \
    pip install --no-cache-dir \
        "fastapi>=0.115.0,<1" \
        "pydantic>=2.9.0,<3" \
        "uvicorn>=0.32.0,<1" \
        "python-multipart>=0.0.12,<1" \
        "PyYAML>=6.0.2,<7" \
        "PyJWT[crypto]>=2.9.0,<3" \
        "paho-mqtt>=2.1.0,<3"; \
    if [ "${INSTALL_CAMERA}" = "1" ]; then \
        pip install --no-cache-dir "av>=14" "Pillow>=11"; \
    fi; \
    rm -rf ./wheels

COPY src ./src
RUN pip install --no-cache-dir --no-deps --no-build-isolation .

# ── Stage 2: lean runtime image ──
FROM ${BASE_IMAGE} AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    BAMBU_GATEWAY_CONFIG=/config/config.yaml \
    TMPDIR=/var/lib/bambu-print-gateway/uploads/.tmp

RUN set -eux; \
    groupadd --gid 10001 gateway; \
    useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin gateway; \
    mkdir -p /app /config /var/lib/bambu-print-gateway/uploads/.tmp; \
    chown -R 10001:10001 /var/lib/bambu-print-gateway

COPY --from=builder /opt/venv /opt/venv

WORKDIR /app
USER 10001:10001

EXPOSE 18090 18091

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import os, urllib.request, yaml; cfg = yaml.safe_load(open(os.environ.get('BAMBU_GATEWAY_CONFIG', '/config/config.yaml'), encoding='utf-8')) or {}; srv = cfg.get('server') or {}; addr = srv.get('lan_listen') or srv.get('wan_listen') or '127.0.0.1:18090'; port = int(str(addr).rsplit(':', 1)[-1]); urllib.request.urlopen(f'http://127.0.0.1:{port}/healthz', timeout=3)" || exit 1

ENTRYPOINT ["bambu-print-gateway"]
