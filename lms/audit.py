"""Audit logging (Milestone 1, Section 7.7).

Every sensitive action writes an append-only AuditLog row and a line in the security log file.
Passwords, session IDs and MFA codes are never logged.
"""
import logging

from django.conf import settings
from django.core.mail import send_mail

from .models import SECURITY, AuditLog, User

log = logging.getLogger("securelearn.security")


def client_ip(request):
    # Behind Nginx the real client address is in X-Real-IP (set by our own proxy only).
    if request is None:
        return None
    return request.META.get("HTTP_X_REAL_IP") or request.META.get("REMOTE_ADDR")


def audit(request, action, entity=None, outcome="success", actor=None, **details):
    if actor is None and request is not None and request.user.is_authenticated:
        actor = request.user
    entry = AuditLog.objects.create(
        actor=actor, action=action,
        entity_type=entity.__class__.__name__ if entity is not None else "",
        entity_id=str(getattr(entity, "pk", "")) if entity is not None else "",
        ip_address=client_ip(request), outcome=outcome, details=details,
    )
    log.info("action=%s outcome=%s actor=%s entity=%s:%s ip=%s details=%s",
             action, outcome, getattr(actor, "username", "-"), entry.entity_type, entry.entity_id,
             entry.ip_address, details)
    return entry


def alert_security_officers(subject, message):
    """Email alert to every active Security Officer (console email backend in development)."""
    recipients = list(User.objects.filter(
        is_active=True, role_assignments__group__name=SECURITY, role_assignments__status="active",
    ).values_list("email", flat=True).distinct())
    log.warning("ALERT %s: %s", subject, message)
    if recipients:
        send_mail(f"[SecureLearn alert] {subject}", message, settings.DEFAULT_FROM_EMAIL, recipients,
                  fail_silently=True)
