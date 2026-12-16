# Mayfly server + reaper (same image, different command).
FROM python:3.13-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.11.19 /uv /bin/uv
ENV UV_PROJECT_ENVIRONMENT=/app/.venv UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
WORKDIR /src
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.13-slim
ARG TARGETARCH=amd64
ARG KUSTOMIZE_VERSION=5.8.1
# kustomize renders every instance overlay. Verified against the release's
# own checksums file.
RUN set -eux; \
    apt-get update; apt-get install -y --no-install-recommends curl ca-certificates; \
    base="https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize%2Fv${KUSTOMIZE_VERSION}"; \
    tgz="kustomize_v${KUSTOMIZE_VERSION}_linux_${TARGETARCH}.tar.gz"; \
    cd /tmp; curl -fsSLO "$base/$tgz"; curl -fsSLO "$base/checksums.txt"; \
    grep " $tgz\$" checksums.txt | sha256sum -c -; \
    tar -xzf "$tgz" -C /usr/local/bin kustomize; rm -f "$tgz" checksums.txt; \
    apt-get purge -y curl; apt-get autoremove -y; rm -rf /var/lib/apt/lists/*; \
    kustomize version
COPY --from=build /app/.venv /app/.venv
COPY templates /app/templates
ENV PATH=/app/.venv/bin:$PATH \
    MAYFLY_TEMPLATES_DIR=/app/templates \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 10001:10001
EXPOSE 8000
CMD ["mayfly-server"]
