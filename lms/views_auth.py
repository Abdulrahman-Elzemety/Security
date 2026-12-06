"""Login, MFA, password and profile pages."""
import base64
import io
import json

import qrcode
import qrcode.image.svg
from django.contrib import messages
from django.contrib.auth import views as auth_views
from django.contrib.auth.decorators import login_not_required
from django.core.mail import send_mail
from django.http import HttpResponse
from django.shortcuts import redirect, render
from django.urls import reverse_lazy
from django.views.decorators.http import require_http_methods
from django_otp import login as otp_login
from django_otp.plugins.otp_totp.models import TOTPDevice

from .audit import audit
from .forms import TOTPForm
from .models import Attendance, Enrolment, Grade, Hold, Submission
from .permissions import current_assignments, is_staff_member


class LoginView(auth_views.LoginView):
    """Django's login view. django-axes counts failures and locks the account after 5."""
    template_name = "lms/login.html"
    redirect_authenticated_user = True


class PasswordChangeView(auth_views.PasswordChangeView):
    template_name = "lms/form.html"
    success_url = reverse_lazy("profile")
    extra_context = {"title": "Change password"}

    def form_valid(self, form):
        response = super().form_valid(form)
        audit(self.request, "password.change", self.request.user)
        notify_user(self.request.user, "Your password was changed",
                    "Your SecureLearn password was just changed. If this was not you, contact IT support now.")
        messages.success(self.request, "Password changed.")
        return response


class PasswordResetConfirmView(auth_views.PasswordResetConfirmView):
    """Single-use reset link (expires after 30 minutes). Every reset is audited and the user is alerted."""
    template_name = "lms/form.html"
    extra_context = {"title": "Choose a new password"}

    def form_valid(self, form):
        response = super().form_valid(form)
        audit(self.request, "password.reset", form.user, actor=form.user)
        notify_user(form.user, "Your password was reset",
                    "Your SecureLearn password was reset with an email link. If this was not you, contact IT support now.")
        return response


def notify_user(user, subject, body):
    """Email alert after password/MFA changes so users notice an account takeover."""
    send_mail(f"[SecureLearn] {subject}", body, None, [user.email], fail_silently=True)


def _qr_svg(url):
    img = qrcode.make(url, image_factory=qrcode.image.svg.SvgPathImage, box_size=8)
    buf = io.BytesIO()
    img.save(buf)
    return base64.b64encode(buf.getvalue()).decode()


@require_http_methods(["GET", "POST"])
def mfa_setup(request):
    """Enrol a TOTP authenticator app. Staff cannot use the system until this is done."""
    if TOTPDevice.objects.filter(user=request.user, confirmed=True).exists():
        return redirect("mfa_verify")
    device = TOTPDevice.objects.filter(user=request.user, confirmed=False).first()
    if device is None:
        device = TOTPDevice.objects.create(user=request.user, name="Authenticator app", confirmed=False)
    form = TOTPForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        if device.verify_token(form.cleaned_data["token"]):
            device.confirmed = True
            device.save()
            otp_login(request, device)
            audit(request, "mfa.enrol", request.user)
            notify_user(request.user, "MFA enabled", "Multi-factor authentication was set up on your account.")
            messages.success(request, "Authenticator app set up.")
            return redirect("dashboard")
        audit(request, "mfa.enrol", request.user, outcome="failed")
        form.add_error("token", "That code is not valid. Check the time on your phone and try again.")
    return render(request, "lms/mfa_setup.html", {"form": form, "qr": _qr_svg(device.config_url)})


@require_http_methods(["GET", "POST"])
def mfa_verify(request):
    device = TOTPDevice.objects.filter(user=request.user, confirmed=True).first()
    if device is None:
        return redirect("mfa_setup")
    form = TOTPForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        if device.verify_is_allowed()[0] and device.verify_token(form.cleaned_data["token"]):
            otp_login(request, device)
            audit(request, "mfa.verify", request.user)
            return redirect(request.GET.get("next") if _safe_next(request) else "dashboard")
        audit(request, "mfa.verify", request.user, outcome="failed")
        form.add_error("token", "Invalid code.")
    return render(request, "lms/form.html", {"form": form, "title": "Enter your authenticator code",
                                             "intro": "Staff accounts need a second factor."})


def _safe_next(request):
    from django.utils.http import url_has_allowed_host_and_scheme
    nxt = request.GET.get("next")
    return bool(nxt) and url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.get_host()},
                                                         require_https=request.is_secure())


def profile(request):
    has_mfa = TOTPDevice.objects.filter(user=request.user, confirmed=True).exists()
    return render(request, "lms/profile.html", {
        "assignments": current_assignments(request.user), "has_mfa": has_mfa,
        "mfa_required": is_staff_member(request.user)})


def export_my_data(request):
    """Data-subject access (GDPR Art. 15): a copy of the user's own personal data."""
    u = request.user
    data = {
        "university_id": u.username, "first_name": u.first_name, "last_name": u.last_name, "email": u.email,
        "date_joined": u.date_joined.isoformat(),
        "roles": [f"{a.group.name} ({a.scope_type})" for a in current_assignments(u)],
        "enrolments": [str(e.module_run) for e in Enrolment.objects.filter(student=u).select_related(
            "module_run__module", "module_run__term")],
        "submissions": [{"assessment": s.assessment.title, "file": s.original_name, "sha256": s.sha256,
                         "submitted_at": s.submitted_at.isoformat()} for s in
                        Submission.objects.filter(student=u).select_related("assessment")],
        "released_grades": [{"assessment": g.submission.assessment.title, "mark": str(g.mark)} for g in
                            Grade.objects.filter(submission__student=u, status=Grade.RELEASED)
                            .select_related("submission__assessment")],
        "attendance": [{"date": a.session_date.isoformat(), "status": a.status} for a in
                       Attendance.objects.filter(student=u)],
        "holds": [{"type": h.type, "placed": h.created_at.isoformat(), "cleared": bool(h.cleared_at)} for h in
                  Hold.objects.filter(student=u)],
    }
    audit(request, "data.export", u)
    resp = HttpResponse(json.dumps(data, indent=2), content_type="application/json")
    resp["Content-Disposition"] = 'attachment; filename="my_securelearn_data.json"'
    return resp


@login_not_required
def lockout(request, credentials=None, *args, **kwargs):
    return render(request, "lms/locked.html", status=429)
