FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt
RUN addgroup --system vulntrack && adduser --system --ingroup vulntrack --home /app vulntrack
COPY --chown=vulntrack:vulntrack . /app/
RUN DJANGO_DEBUG=false DJANGO_SECRET_KEY=build-only-secret DJANGO_ALLOWED_HOSTS=localhost python manage.py collectstatic --noinput
USER vulntrack
EXPOSE 8000
# Ensure the container binds to 0.0.0.0 and listens on the port defined by the environment variable PORT (default 8080 on Cloud Run)
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "vulntrack.wsgi:application"]
