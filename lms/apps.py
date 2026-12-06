from django.apps import AppConfig


class LmsConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "lms"
    verbose_name = "SecureLearn LMS"

    def ready(self):
        from . import security  # noqa: F401  (connects the login/lockout signal handlers)
