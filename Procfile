release: python manage.py migrate --noinput
web: gunicorn ProyectoEvaluacion.wsgi:application --bind 0.0.0.0:${PORT:-8000} --workers 3 --timeout 60 --log-file -
