# ============================================================================
# HandRed — Dockerfile Multi-Entorno Endurecido (ISO/IEC 27001 Least Privilege)
# Compatible con AWS ECS/Fargate, Google Cloud Run, Azure Container Apps y Render
# ============================================================================
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DJANGO_DEBUG=False \
    PORT=8000

WORKDIR /app

# Dependencias de sistema mínimas para compilación/enlace de mysqlclient
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        default-libmysqlclient-dev \
        pkg-config \
        curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY . /app/

# Usuario no privilegiado (OWASP Container Security / ISO 27001 A.8.2)
RUN addgroup --system handred \
    && adduser --system --ingroup handred handred \
    && mkdir -p /app/logs /app/staticfiles \
    && DJANGO_SECRET_KEY="build-time-collectstatic-placeholder-key-do-not-use-in-runtime-0123456789" \
       DB_ENGINE="sqlite3" \
       python manage.py collectstatic --noinput \
    && chown -R handred:handred /app

USER handred

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:${PORT}/healthz/ || exit 1

CMD ["sh", "-c", "python manage.py migrate --noinput && gunicorn ProyectoEvaluacion.wsgi:application --bind 0.0.0.0:${PORT} --workers 3 --timeout 60 --access-logfile -"]
