FROM python:3.11-slim

LABEL maintainer="CTF Futuro Hacker"
LABEL description="Plataforma CTF educativa - Ekoparty Lima"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl dos2unix \
    && rm -rf /var/lib/apt/lists/*

COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/
COPY run.py .
COPY start.sh .
COPY scripts/ ./scripts/

# Convertir CRLF → LF por si el archivo viene de Windows
RUN dos2unix start.sh && chmod +x start.sh

RUN mkdir -p /app/app/data /app/app/private && \
    useradd -m -u 1001 ctfuser && \
    chown -R ctfuser:ctfuser /app

USER ctfuser

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:${PORT}/health || exit 1

EXPOSE ${PORT}

CMD ["./start.sh"]
