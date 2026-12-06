"""Django admin is only for the break-glass superuser (emergencies). It sits behind TOTP MFA
(OTPAdminSite, see securelearn/urls.py) at a non-default URL. Audit and grade history are read-only."""
from django.contrib import admin

from .models import AuditLog, GradeHistory, RoleAssignment, User


@admin.register(User)
class UserAdmin(admin.ModelAdmin):
    list_display = ["username", "first_name", "last_name", "email", "is_active"]
    search_fields = ["username", "last_name", "email"]
    exclude = ["password"]


@admin.register(RoleAssignment)
class RoleAssignmentAdmin(admin.ModelAdmin):
    list_display = ["user", "group", "scope_type", "status", "expires_at"]
    list_filter = ["group", "status", "scope_type"]


class ReadOnlyAdmin(admin.ModelAdmin):
    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(AuditLog)
class AuditLogAdmin(ReadOnlyAdmin):
    list_display = ["created_at", "actor", "action", "outcome", "ip_address"]
    list_filter = ["outcome", "action"]


@admin.register(GradeHistory)
class GradeHistoryAdmin(ReadOnlyAdmin):
    list_display = ["changed_at", "grade", "old_mark", "new_mark", "changed_by", "reason"]
