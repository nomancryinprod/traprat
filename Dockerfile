# Traprat minimal hardened runtime image
# Build binary first on Linux x86_64 with Nomancry:
#   nc check && nc audit && nc build -o traprat
#   docker build -t traprat:latest .

FROM debian:bookworm-slim

RUN groupadd --gid 10001 traprat \
    && useradd --uid 10001 --gid 10001 --home-dir /var/lib/traprat --shell /usr/sbin/nologin traprat \
    && mkdir -p /var/lib/traprat \
    && chown 10001:10001 /var/lib/traprat \
    && chmod 0700 /var/lib/traprat

COPY --chown=0:0 --chmod=0555 traprat /usr/local/bin/traprat

USER 10001:10001
WORKDIR /var/lib/traprat

ENV TRAPRAT_HOST=0.0.0.0 \
    TRAPRAT_PORT=8088 \
    TRAPRAT_DOMAIN=kestrelfreight.localhost \
    TRAPRAT_SECRET_FILE=/var/lib/traprat/traprat.secret \
    TRAPRAT_EVENTS_FILE=/var/lib/traprat/events.jsonl \
    TRAPRAT_RATE_BURST=30 \
    TRAPRAT_RATE_PER_SEC=10 \
    TRAPRAT_MAX_TARPIT_MS=200

EXPOSE 8088

ENTRYPOINT ["/usr/local/bin/traprat"]
