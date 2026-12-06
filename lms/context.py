"""Navigation links shown for the user's roles. Hiding a link is only convenience:
every page also checks permissions on the server."""
from .models import (ACADEMIC_MANAGER, EXAMS, IT_ADMIN, LECTURER, MODULE_LEADER, REGISTRY, SECURITY, STUDENT,
                     STUDENT_SERVICES, RoleAssignment)
from .permissions import current_assignments, role_names


def nav(request):
    user = getattr(request, "user", None)
    if not user or not user.is_authenticated:
        return {}
    roles = role_names(user)
    links = [("dashboard", "Home")]
    if STUDENT in roles:
        links.append(("my_grades", "My grades"))
    if any(a.group.name == LECTURER and a.scope_type == RoleAssignment.TUTEE for a in current_assignments(user)):
        links.append(("tutees", "My tutees"))
    if roles & {MODULE_LEADER, ACADEMIC_MANAGER, EXAMS}:
        links.append(("change_requests", "Grade changes"))
    if EXAMS in roles:
        links.append(("exams", "Release grades"))
    if ACADEMIC_MANAGER in roles:
        links += [("reports", "Reports"), ("approvals", "Approvals")]
    if REGISTRY in roles:
        links.append(("registry", "Registry"))
    if STUDENT_SERVICES in roles:
        links.append(("holds", "Holds"))
    if IT_ADMIN in roles:
        links.append(("users", "Users"))
    if SECURITY in roles:
        links += [("audit", "Audit log"), ("access_review", "Access review")]
    links.append(("profile", "Profile"))
    return {"nav_links": links, "my_roles": sorted(roles)}
