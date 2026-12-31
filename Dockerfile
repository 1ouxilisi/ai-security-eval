# syntax=docker/dockerfile:1
FROM python:3.11-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build
COPY pyproject.toml MANIFEST.in README.md ./
COPY aisec_eval ./aisec_eval
RUN python -m pip install --no-cache-dir build \
    && python -m build --wheel --outdir /dist


FROM python:3.11-slim

ARG AISEC_VERSION=0.56.0
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    AISEC_EVAL_OUTPUT_DIR=/work/reports

LABEL org.opencontainers.image.title="ai-security-eval" \
      org.opencontainers.image.description="Production AI security evaluation, regression and CI gate CLI" \
      org.opencontainers.image.version="${AISEC_VERSION}"

RUN groupadd --gid 10001 aisec \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin aisec \
    && mkdir -p /work/reports \
    && chown -R aisec:aisec /work

COPY --from=builder /dist/*.whl /tmp/
COPY scripts/run_ci.sh /usr/local/bin/run_ci.sh
RUN python -m pip install --no-cache-dir /tmp/*.whl \
    && rm -f /tmp/*.whl \
    && chmod 0755 /usr/local/bin/run_ci.sh

WORKDIR /work
USER aisec
VOLUME ["/work/reports"]
ENTRYPOINT ["aisec-eval"]
CMD ["--help"]
