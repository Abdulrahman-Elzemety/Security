# SecureLearn LMS – Simpsons University

KH6000CMD Security coursework (2026/27) – secure web application.
Author: Abdulrahman Elzemety (202000571)

SecureLearn is a Learning Management System built with **Django 5.2 LTS**, **PostgreSQL 16** and **Nginx**,
run as Docker containers. It implements the design from Milestone 1: 12 roles with scopes, a grading workflow
with separation of duties, TOTP multi-factor authentication for staff, and an append-only audit log.

## Run it (Docker – the intended way)

1. Install Docker Desktop.
2. `copy .env.example .env` and change every `change-me` value.
3. `docker compose up --build`
4. Open **https://localhost** (the local certificate is self-signed, so accept the browser warning).

Containers: `nginx` (only one with published ports 80/443) → `web` (Django + Gunicorn, non-root)
→ `db` (PostgreSQL on an internal network with no internet access).

## Run it without Docker (quick local check)

```
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
set DJANGO_SECRET_KEY=any-long-local-value
set DJANGO_SECURE=False
.venv\Scripts\python manage.py migrate
.venv\Scripts\python manage.py seed_demo
.venv\Scripts\python manage.py runserver
```
Then open http://127.0.0.1:8000 (SQLite is used when `POSTGRES_HOST` is not set – testing only).

## Demo accounts (test data only)

All demo accounts use the password **`password!123`**. Staff accounts must set up an
authenticator app (Google/Microsoft Authenticator) at first login.

| ID | Name | Role (scope) |
|---|---|---|
| s1001 | Bart Simpson | Student |
| s1002 | Lisa Simpson | Student |
| s1003 | Milhouse Van Houten | Student (has a financial hold) |
| g1001 | Gil Gunderson | Guest (Security module run, 90 days) |
| t2001 | Martin Prince | Teaching Assistant (Security) |
| l2001 | Edna Krabappel | Lecturer (Security) + personal tutor of s1001 |
| l2002 | Dewey Largo | Lecturer (Machine Learning) |
| m2001 | Seymour Skinner | Module Leader (Security) |
| m2002 | Elizabeth Hoover | Module Leader (Machine Learning) |
| a3001 | Gary Chalmers | Academic Manager (Computer Science department) |
| r4001 | Patty Bouvier | Registry Officer |
| e4002 | Selma Bouvier | Exams Officer |
| ss4003 | Helen Lovejoy | Student Services Officer |
| v5001 | John Frink | Reviewer / external examiner (Security, 90 days) |
| it6001 | Carl Carlson | IT Administrator |
| sec6002 | Lenny Leonard | Security Officer |

Break-glass superuser: create one with `python manage.py createsuperuser`; the admin site is at
`DJANGO_ADMIN_URL` and also needs MFA.

## Security tests and scans

```
python manage.py test lms                             # 37 security tests
bandit -r lms securelearn -x lms/tests.py,lms/migrations
pip-audit -r requirements.txt
python manage.py check --deploy
```
The same checks run on every push in GitHub Actions (`.github/workflows/security.yml`).

## Where each control lives

| Control | File |
|---|---|
| Roles, scopes, deny-by-default checks | `lms/permissions.py` |
| Grading workflow, IDOR checks, uploads | `lms/views_teaching.py` |
| Users, roles, approvals, holds, audit view | `lms/views_admin.py` |
| Login, MFA, password change, data export | `lms/views_auth.py` |
| Staff MFA enforcement, 403 logging, login alerts | `lms/security.py` |
| Upload allow-list and file-content check | `lms/forms.py` |
| Audit log and alerts | `lms/audit.py` |
| Database constraints, append-only tables | `lms/models.py` |
| Least-privilege DB grants | `lms/management/commands/secure_db.py`, `docker/db-init.sh` |
| HTTPS, headers, CSP, cookies, lockout | `securelearn/settings.py` |
| TLS, rate limits, upload size | `docker/nginx/nginx.conf` |
