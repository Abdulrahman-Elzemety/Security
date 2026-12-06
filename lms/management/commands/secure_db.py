"""Apply least-privilege grants in PostgreSQL (Milestone 1, 7.3).

Run as the admin database account after migrations:
    python manage.py secure_db --database admin

lms_app may read and write application tables, but has no schema rights and cannot
UPDATE, DELETE or TRUNCATE the append-only audit_logs and grade_history tables.
"""
from django.conf import settings
from django.core.management.base import BaseCommand
from django.db import connections


class Command(BaseCommand):
    help = "Grant least privilege to the application database account (PostgreSQL only)."

    def add_arguments(self, parser):
        parser.add_argument("--database", default="admin")

    def handle(self, *args, **opts):
        conn = connections[opts["database"]]
        if conn.vendor != "postgresql":
            self.stdout.write("Not PostgreSQL - nothing to do (SQLite is for local testing only).")
            return
        app_user = settings.DATABASES["default"]["USER"]
        q = conn.ops.quote_name
        with conn.cursor() as c:
            c.execute(f"REVOKE ALL ON SCHEMA public FROM PUBLIC")
            c.execute(f"GRANT USAGE ON SCHEMA public TO {q(app_user)}")
            c.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {q(app_user)}")
            c.execute(f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {q(app_user)}")
            for table in ("audit_logs", "grade_history"):
                c.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON {q(table)} FROM {q(app_user)}")
        self.stdout.write(self.style.SUCCESS(
            f"Grants applied: {app_user} cannot change schema or UPDATE/DELETE audit_logs and grade_history."))
