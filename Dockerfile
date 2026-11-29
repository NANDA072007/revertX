# Multi-stage uv build for RevertX HTTP Gateway & Safety Console
FROM python:3.12-slim AS builder

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/
WORKDIR /app

COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project

COPY src/ src/
COPY policies/ policies/
RUN uv sync --frozen --no-dev

FROM python:3.12-slim AS runtime
WORKDIR /app

COPY --from=builder /app/.venv /app/.venv
COPY --from=builder /app/src /app/src
COPY --from=builder /app/policies /app/policies

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    REVERTX_POLICY_PATH="/app/policies/policy.yaml"

EXPOSE 8000 8080
CMD ["revertx", "dashboard", "--host", "0.0.0.0", "--port", "8000"]
