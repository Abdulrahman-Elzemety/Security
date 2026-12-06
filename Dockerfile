FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1

# Run as a non-root user (Milestone 1, 7.5)
RUN useradd --create-home --uid 10001 app
WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY --chown=app:app . .
RUN chmod +x docker/entrypoint.sh && mkdir -p /data/media /data/logs /app/staticfiles \
    && chown -R app:app /data /app/staticfiles

USER app
EXPOSE 8000
ENTRYPOINT ["docker/entrypoint.sh"]
