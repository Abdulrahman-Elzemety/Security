#!/bin/sh
# Start-up for the Django container.
set -e

# Migrations run as the admin DB account; the app itself runs as the limited lms_app account.
python manage.py migrate --database admin --noinput
python manage.py secure_db --database admin
python manage.py collectstatic --noinput --clear

if [ "$SEED_DEMO" = "1" ]; then
  python manage.py seed_demo
fi

exec gunicorn securelearn.wsgi:application --bind 0.0.0.0:8000 --workers 3 --timeout 60 --access-logfile -
