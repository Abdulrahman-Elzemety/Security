"""SecureLearn settings.

All secrets come from environment variables (.env file, never committed to Git).
Security controls map to Milestone 1, Section 7.
"""
import os
import sys
from datetime import timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def env(name, default=None):
    return os.environ.get(name, default)


def env_bool(name, default=False):
    return env(name, str(default)).lower() in ("1", "true", "yes")


SECRET_KEY = env("DJANGO_SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("DJANGO_SECRET_KEY is not set (see .env.example)")

DEBUG = env_bool("DJANGO_DEBUG", False)  # never True in production
ALLOWED_HOSTS = [h.strip() for h in env("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if h.strip()]
CSRF_TRUSTED_ORIGINS = [o.strip() for o in env("DJANGO_CSRF_TRUSTED_ORIGINS", "https://localhost").split(",")
                        if o.strip()]
ADMIN_URL = env("DJANGO_ADMIN_URL", "break-glass-admin/")

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "django_otp",
    "django_otp.plugins.otp_totp",
    "axes",
    "csp",
    "lms",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.auth.middleware.LoginRequiredMiddleware",  # deny by default: every page needs login
    "django_otp.middleware.OTPMiddleware",
    "lms.security.StaffMFAMiddleware",
    "lms.security.NoStoreMiddleware",  # no caching of logged-in pages
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "csp.middleware.CSPMiddleware",
    "axes.middleware.AxesMiddleware",  # must be last
]

ROOT_URLCONF = "securelearn.urls"
WSGI_APPLICATION = "securelearn.wsgi.application"

TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "DIRS": [],
    "APP_DIRS": True,  # templates auto-escape all output (XSS protection)
    "OPTIONS": {"context_processors": [
        "django.template.context_processors.request",
        "django.contrib.auth.context_processors.auth",
        "django.contrib.messages.context_processors.messages",
        "lms.context.nav",
    ]},
}]

# ---------------------------------------------------------------- database (Milestone 1, 7.3)
# PostgreSQL in Docker. The app connects as lms_app (no schema rights, cannot UPDATE/DELETE
# audit_logs or grade_history); migrations run as lms_admin. SQLite is only for quick local tests.
if env("POSTGRES_HOST"):
    _pg = {"ENGINE": "django.db.backends.postgresql", "HOST": env("POSTGRES_HOST"), "PORT": env("POSTGRES_PORT", "5432"),
           "NAME": env("POSTGRES_DB", "securelearn")}
    DATABASES = {
        "default": {**_pg, "USER": env("DB_APP_USER", "lms_app"), "PASSWORD": env("DB_APP_PASSWORD")},
        "admin": {**_pg, "USER": env("DB_ADMIN_USER", "lms_admin"), "PASSWORD": env("DB_ADMIN_PASSWORD")},
    }
else:
    DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": BASE_DIR / "dev.sqlite3"}}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# ---------------------------------------------------------------- authentication (Milestone 1, 7.2)
AUTH_USER_MODEL = "lms.User"
AUTHENTICATION_BACKENDS = [
    "axes.backends.AxesStandaloneBackend",  # brute-force lockout, checked first
    "django.contrib.auth.backends.ModelBackend",
]
PASSWORD_HASHERS = ["django.contrib.auth.hashers.Argon2PasswordHasher"]  # Argon2id
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]
LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "dashboard"
LOGOUT_REDIRECT_URL = "login"
PASSWORD_RESET_TIMEOUT = 30 * 60  # reset links expire after 30 minutes

# Lockout: 5 failed logins -> account locked for 15 minutes (django-axes)
AXES_FAILURE_LIMIT = 5
AXES_COOLOFF_TIME = timedelta(minutes=15)
# Lock the account after 5 failures, and also block an IP after 5 failures (stops password spraying).
AXES_LOCKOUT_PARAMETERS = ["username", "ip_address"]
AXES_CLIENT_IP_CALLABLE = "lms.audit.client_ip"  # real client IP from our own Nginx (X-Real-IP)
AXES_RESET_ON_SUCCESS = True
AXES_LOCKOUT_CALLABLE = "lms.views_auth.lockout"

OTP_TOTP_ISSUER = "SecureLearn"

# ---------------------------------------------------------------- sessions and cookies (Milestone 1, 7.1)
SECURE = env_bool("DJANGO_SECURE", True)  # False only for plain-HTTP local development
SESSION_COOKIE_AGE = 30 * 60              # 30 minutes idle timeout
SESSION_SAVE_EVERY_REQUEST = True         # ...measured from the last request
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = SECURE
CSRF_COOKIE_SECURE = SECURE
CSRF_COOKIE_HTTPONLY = True

# ---------------------------------------------------------------- HTTPS and security headers
SECURE_SSL_REDIRECT = SECURE
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")  # set by our Nginx only
SECURE_HSTS_SECONDS = 31536000 if SECURE else 0                # 1 year
SECURE_HSTS_INCLUDE_SUBDOMAINS = SECURE
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "strict-origin-when-cross-origin"
X_FRAME_OPTIONS = "DENY"
CONTENT_SECURITY_POLICY = {"DIRECTIVES": {
    "default-src": ["'self'"],
    "script-src": ["'self'"],
    "style-src": ["'self'"],
    "img-src": ["'self'", "data:"],  # data: only for the MFA QR code
    "form-action": ["'self'"],
    "frame-ancestors": ["'none'"],
    "object-src": ["'none'"],
    "base-uri": ["'self'"],
}}

# ---------------------------------------------------------------- files
STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
MEDIA_ROOT = Path(env("MEDIA_ROOT", BASE_DIR / "private_media"))  # never served directly by the web server
MAX_UPLOAD_BYTES = 20 * 1024 * 1024
DATA_UPLOAD_MAX_MEMORY_SIZE = 5 * 1024 * 1024
STORAGES = {
    # Uploads: readable only by the app user (owner) and its group.
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage",
                "OPTIONS": {"file_permissions_mode": 0o640, "directory_permissions_mode": 0o750}},
    # Static CSS must be readable by the Nginx container.
    "staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage",
                    "OPTIONS": {"file_permissions_mode": 0o644, "directory_permissions_mode": 0o755}},
}

# ---------------------------------------------------------------- email (alerts and password resets)
EMAIL_BACKEND = env("EMAIL_BACKEND", "django.core.mail.backends.console.EmailBackend")
EMAIL_HOST = env("EMAIL_HOST", "")
EMAIL_PORT = int(env("EMAIL_PORT", "587"))
EMAIL_USE_TLS = True
EMAIL_HOST_USER = env("EMAIL_HOST_USER", "")
EMAIL_HOST_PASSWORD = env("EMAIL_HOST_PASSWORD", "")
DEFAULT_FROM_EMAIL = env("DEFAULT_FROM_EMAIL", "securelearn@simpsons.example")

# ---------------------------------------------------------------- logging (Milestone 1, 7.7)
LOG_DIR = Path(env("LOG_DIR", BASE_DIR / "logs"))
LOG_DIR.mkdir(parents=True, exist_ok=True)
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"utc": {"format": "%(asctime)s %(levelname)s %(name)s %(message)s"}},
    "handlers": {
        "console": {"class": "logging.StreamHandler", "formatter": "utc"},
        "security_file": {"class": "logging.handlers.RotatingFileHandler", "filename": LOG_DIR / "security.log",
                          "maxBytes": 5_000_000, "backupCount": 10, "formatter": "utc"},
        "app_file": {"class": "logging.handlers.RotatingFileHandler", "filename": LOG_DIR / "app.log",
                     "maxBytes": 5_000_000, "backupCount": 5, "formatter": "utc"},
    },
    "loggers": {
        "securelearn.security": {"handlers": ["console", "security_file"], "level": "INFO", "propagate": False},
        "axes": {"handlers": ["console", "security_file"], "level": "INFO", "propagate": False},
        "django": {"handlers": ["console", "app_file"], "level": "WARNING"},
    },
}

if len(sys.argv) > 1 and sys.argv[1] == "test":
    # Keep test output readable; the log files still record everything.
    LOGGING["handlers"]["console"]["level"] = "CRITICAL"

LANGUAGE_CODE = "en-gb"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True
