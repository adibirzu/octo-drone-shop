# Pin the base image per tenancy build. For reproducibility, override
# PYTHON_BASE at build time with a digest-locked reference:
#   docker build --build-arg PYTHON_BASE=docker.io/library/python:3.12-slim@sha256:<digest> .
# The floating tag below is acceptable for local development only.
#
# BUILD CONTEXT IS THE REPO ROOT (octo-drone-shop/). The image installs two
# sibling editable packages (services/cache/client and services/async-worker)
# vendored under ./services/. Build with:
#     docker build -t <image>:<tag> .
ARG PYTHON_BASE=docker.io/library/python:3.12-slim

# ── Builder stage: install Python deps + local editable packages ───
FROM ${PYTHON_BASE} AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN find /etc/apt -type f \( -name '*.list' -o -name '*.sources' \) -exec sed -i 's|http://|https://|g' {} + && \
    apt-get update && apt-get install -y --no-install-recommends \
        gcc build-essential ca-certificates && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Copy requirements + local packages referenced by requirements-dev.txt
COPY requirements.txt requirements.txt
COPY services/cache/client services/cache/client
COPY services/async-worker services/async-worker

RUN pip install --upgrade pip setuptools wheel && \
    pip install --prefix=/install --ignore-installed -r requirements.txt && \
    pip install --prefix=/install --ignore-installed --no-deps \
        ./services/cache/client \
        ./services/async-worker

# ── Runtime stage: slim, non-root ──────────────────────────────────
FROM ${PYTHON_BASE}

ARG SOURCE_COMMIT
ARG BUILD_VERSION
RUN test "${#SOURCE_COMMIT}" -eq 40 && printf '%s' "${SOURCE_COMMIT}" | grep -Eq '^[0-9a-f]{40}$'

ENV SOURCE_COMMIT=${SOURCE_COMMIT} \
    GIT_SHA=${SOURCE_COMMIT} \
    BUILD_VERSION=${BUILD_VERSION} \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/usr/local/bin:${PATH}"

# Runtime dependencies
RUN find /etc/apt -type f \( -name '*.list' -o -name '*.sources' \) -exec sed -i 's|http://|https://|g' {} + && \
    apt-get update && apt-get install -y --no-install-recommends \
        curl ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --create-home --shell /bin/bash --uid 10001 appuser

COPY --from=builder /install /usr/local

WORKDIR /app
COPY server /app/server

RUN chmod -R a+rX /app && chown -R appuser:appuser /app
USER appuser

EXPOSE 8080

CMD ["uvicorn", "server.main:app", "--host", "0.0.0.0", "--port", "8080"]
