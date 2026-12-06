"""Cross-cutting security: staff MFA enforcement, logged 403/error pages, login/lockout signals."""
from datetime import timedelta

from axes.signals import user_locked_out
from django.contrib.auth.signals import user_logged_in, user_login_failed
from django.dispatch import receiver
from django.shortcuts import redirect, render
from django.urls import Resolver404, resolve
from django.utils import timezone
from django.utils.cache import add_never_cache_headers

from .audit import alert_security_officers, audit
from .models import AuditLog
from .permissions import is_staff_member

MFA_EXEMPT = {"mfa_setup", "mfa_verify", "logout", "login", "lockout"}


class StaffMFAMiddleware:
    """Staff (and the break-glass superuser) must pass TOTP MFA before using any page."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = request.user
        if user.is_authenticated and (user.is_superuser or is_staff_member(user)) and not user.is_verified():
            try:
                name = resolve(request.path_info).url_name
            except Resolver404:
                name = None
            if name not in MFA_EXEMPT and not request.path_info.startswith("/static/"):
                return redirect("mfa_verify")
        return self.get_response(request)


class NoStoreMiddleware:
    """Pages for logged-in users (grades, submissions, personal data) must never be cached by the browser
    or a proxy, so the next person on a shared PC cannot press Back and see them (ZAP finding Z-01)."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if request.user.is_authenticated and not request.path_info.startswith("/static/"):
            add_never_cache_headers(response)  # Cache-Control: max-age=0, no-cache, no-store, must-revalidate, private
        return response


def permission_denied(request, exception=None):
    """Deny by default: every 403 is recorded in the audit log."""
    audit(request, "access.denied", outcome="denied", path=request.path[:200], method=request.method)
    return render(request, "lms/error.html", {"code": 403, "message": "You do not have permission to do that."},
                  status=403)


def page_not_found(request, exception=None):
    return render(request, "lms/error.html", {"code": 404, "message": "Page not found."}, status=404)


def server_error(request):
    # Generic message only; full details go to the server log (DEBUG is off in production).
    return render(request, "lms/error.html", {"code": 500, "message": "Something went wrong. Please try again "
                                              "later."}, status=500)


def bad_request(request, exception=None):
    return render(request, "lms/error.html", {"code": 400, "message": "Bad request."}, status=400)


# ---------------------------------------------------------------- signals

@receiver(user_logged_in)
def on_login(sender, request, user, **kwargs):
    audit(request, "login.success", user, actor=user)
    if user.is_superuser:
        alert_security_officers("Break-glass superuser login",
                                f"Superuser {user.username} logged in at {timezone.now():%Y-%m-%d %H:%M} UTC.")


@receiver(user_login_failed)
def on_login_failed(sender, credentials, request=None, **kwargs):
    username = str(credentials.get("username", ""))[:20]  # the password is never logged
    audit(request, "login.failed", outcome="failed", username=username)
    recent = AuditLog.objects.filter(action="login.failed", details__username=username,
                                     created_at__gte=timezone.now() - timedelta(hours=1)).count()
    if recent == 10:
        alert_security_officers("10 failed logins", f"Account '{username}' had 10 failed logins in one hour.")


@receiver(user_locked_out)
def on_locked_out(sender, request, username, ip_address, **kwargs):
    audit(request, "account.locked", outcome="denied", username=str(username)[:20], ip=ip_address)
