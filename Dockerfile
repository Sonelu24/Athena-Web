FROM python:3.12-slim

LABEL org.opencontainers.image.title="Athena-Web" \
      org.opencontainers.image.description="Localhost Purple Team SOC, Mini-SIEM & Recon Platform (20 pure-stdlib tools)" \
      org.opencontainers.image.authors="Alexandru Iosif Mocanu (Sonelu)" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONIOENCODING=utf-8 \
    ATHENA_DB_PATH=/app/data/athena.db

WORKDIR /app

# Create unprivileged runtime user/group
RUN groupadd --gid 1000 athena \
    && useradd --uid 1000 --gid athena --home-dir /app --shell /usr/sbin/nologin athena

COPY app.py storage.py audit_engine.py extensions.py siem_engine.py watchers.py LICENSE README.md ./
COPY rules ./rules
COPY static ./static
COPY templates ./templates
COPY logos ./logos
COPY tools ./tools
COPY uploads ./uploads

RUN mkdir -p /app/data /app/uploads \
    && chown -R athena:athena /app/data /app/uploads

USER athena

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/status', timeout=3)"]

CMD ["python", "app.py", "--host", "0.0.0.0", "--port", "8080"]
