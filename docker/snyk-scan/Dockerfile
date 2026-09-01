FROM node:20-bookworm-slim

ARG SNYK_VERSION=1.1294.0

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && npm install -g snyk@${SNYK_VERSION} \
    && snyk --version

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENV SCAN_TARGET=/work/repo
ENV OUT_SARIF=/out/snyk.sarif

WORKDIR /work

ENTRYPOINT ["/entrypoint.sh"]
