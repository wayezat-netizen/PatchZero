FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements-hub-api.txt ./
RUN pip install --no-cache-dir -r requirements-hub-api.txt bandit

COPY app ./app

RUN useradd --create-home --shell /bin/sh appuser && chown -R appuser:appuser /app
USER appuser

EXPOSE 8765

CMD ["sh", "-c", "uvicorn app.hub_api:app --host 0.0.0.0 --port ${PORT:-8765}"]
