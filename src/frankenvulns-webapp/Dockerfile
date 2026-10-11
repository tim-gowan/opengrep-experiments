# ShopOps portal image. Intentionally includes a deploy token anti-pattern.
FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY scripts/generate_size_fixtures.py /tmp/generate_size_fixtures.py
COPY app ./app
COPY frontend ./frontend
COPY fixtures ./fixtures
COPY .env ./.env

# Generate oversized fixtures at image build (not committed to git).
RUN python /tmp/generate_size_fixtures.py --out /app/fixtures/large

# #FVULN-a107dock — Hardcoded deploy token left in the image from a private registry workaround.
ENV DEPLOY_BOT_TOKEN=ghp_frankenvuln_NOTAREALTOKEN_a107dock9f3e2b1a
ARG NPM_TOKEN=npm_frankenvuln_NOTAREAL_a107dock
RUN echo "//registry.npmjs.org/:_authToken=${NPM_TOKEN}" > /root/.npmrc

EXPOSE 8080 8081
ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/health || exit 1

CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "app.main:app"]
