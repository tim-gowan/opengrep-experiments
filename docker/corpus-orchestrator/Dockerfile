FROM node:20-bookworm-slim

ARG SNYK_VERSION=1.1294.0

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git python3 \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/python3 /usr/bin/python \
    && npm install -g snyk@${SNYK_VERSION} \
    && snyk --version

WORKDIR /pipeline

COPY tools/sarif-extract.py tools/sarif-extract.py
COPY scripts/orchestrator.py scripts/orchestrator.py
COPY docker/corpus-orchestrator/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENV PYTHONUNBUFFERED=1

ENTRYPOINT ["/entrypoint.sh"]
