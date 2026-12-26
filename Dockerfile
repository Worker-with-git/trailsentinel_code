FROM node:24-slim AS web-builder
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM python:3.14-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/app/.venv \
    PATH="/app/.venv/bin:$PATH"

WORKDIR /app

RUN pip install --no-cache-dir uv

COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev

COPY trailsentinel ./trailsentinel
COPY migrations ./migrations
COPY alembic.ini ./
COPY --from=web-builder /web/dist ./web/dist

RUN groupadd --gid 10001 trailsentinel \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin trailsentinel \
    && mkdir -p /app/data \
    && chown trailsentinel:trailsentinel /app /app/data

USER trailsentinel
EXPOSE 8000

CMD ["python", "-m", "trailsentinel", "app", "serve", "--host", "0.0.0.0", "--port", "8000"]
