# Build context is deception/ (see docker-compose.yml) so the canary lures can be copied in.
FROM python:3.12-alpine

LABEL org.opencontainers.image.title="artex-detection-kit honeypot" \
      org.opencontainers.image.description="Low-interaction web honeypot for autonomous AI attack agents" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN addgroup -S honeypot && adduser -S -G honeypot -H -s /sbin/nologin honeypot \
    && mkdir -p /app/lures /var/log/honeypot \
    && chown honeypot:honeypot /var/log/honeypot

COPY honeypot/honeypot.py /app/honeypot.py
COPY canaries/decoys/context-bombs/ /app/lures/

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HONEYPOT_HOST=0.0.0.0 \
    HONEYPOT_PORT=8080 \
    HONEYPOT_LOG=/var/log/honeypot/events.jsonl \
    HONEYPOT_LURE_DIR=/app/lures

USER honeypot
WORKDIR /app
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD python3 -c "import socket; socket.create_connection(('127.0.0.1', 8080), 2).close()" || exit 1

ENTRYPOINT ["python3", "-I", "/app/honeypot.py"]
CMD ["serve"]
