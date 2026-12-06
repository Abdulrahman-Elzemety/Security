#!/bin/sh
# Runs once when the PostgreSQL volume is first created.
# Creates two least-privilege accounts (Milestone 1, 7.3):
#   lms_admin - owns the schema, used only for migrations
#   lms_app   - used by the running application (grants applied by `manage.py secure_db`)
set -e

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<EOSQL
CREATE ROLE lms_admin LOGIN PASSWORD '${DB_ADMIN_PASSWORD}';
CREATE ROLE lms_app LOGIN PASSWORD '${DB_APP_PASSWORD}';
ALTER DATABASE "${POSTGRES_DB}" OWNER TO lms_admin;
ALTER SCHEMA public OWNER TO lms_admin;
REVOKE ALL ON DATABASE "${POSTGRES_DB}" FROM PUBLIC;
GRANT CONNECT ON DATABASE "${POSTGRES_DB}" TO lms_app;
EOSQL

# The postgres superuser may not log in over the network, only from inside the container.
sed -i '1i host all postgres all reject' "$PGDATA/pg_hba.conf"
