from django.conf import settings
from django.contrib import admin
from django.urls import include, path
from django_otp.admin import OTPAdminSite

# Break-glass superuser only: the Django admin requires a verified TOTP device too,
# and lives at a non-default path set in the environment.
admin.site.__class__ = OTPAdminSite

urlpatterns = [
    path(settings.ADMIN_URL, admin.site.urls),
    path("", include("lms.urls")),
]

handler400 = "lms.security.bad_request"
handler403 = "lms.security.permission_denied"
handler404 = "lms.security.page_not_found"
handler500 = "lms.security.server_error"
