# Production image for ThreatLens (used by Railway and any Docker host)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8080

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .
RUN useradd --create-home appuser && mkdir -p instance && chown -R appuser /app
USER appuser

# One worker keeps the live event stream and threat feeds in a single process;
# threads serve many browsers (each live connection holds one thread).
CMD gunicorn wsgi:app --bind 0.0.0.0:${PORT} --workers 1 --worker-class gthread --threads 64 --timeout 120 --access-logfile -
