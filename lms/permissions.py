"""Role-based access control with scopes (Milestone 1, Section 4).

A role says WHAT a user may do; a scope says WHERE (a module run, programme,
department, faculty or the whole university). Every view calls has_role() on the
server. Anything not explicitly allowed is denied (deny by default).
"""
from functools import wraps

from django.core.exceptions import PermissionDenied
from django.db.models import Q
from django.utils import timezone

from .models import (
    ACADEMIC_MANAGER, EXAMS, GUEST, LECTURER, MODULE_LEADER, REVIEWER, STAFF_ROLES, STUDENT, TA,
    Enrolment, ModuleRun, RoleAssignment,
)

RA = RoleAssignment


def current_assignments(user):
    """Active, unexpired role assignments of a user (cached per request object)."""
    if not user.is_authenticated or not user.is_active:
        return []
    cache = getattr(user, "_ra_cache", None)
    if cache is None:
        cache = list(
            RA.objects.filter(user=user, status=RA.ACTIVE)
            .filter(Q(expires_at__isnull=True) | Q(expires_at__gt=timezone.now()))
            .select_related("group"))
        user._ra_cache = cache
    return cache


def role_names(user):
    return {a.group.name for a in current_assignments(user)}


def is_staff_member(user):
    return bool(role_names(user) & set(STAFF_ROLES))


def _scope_ids(module_run):
    m = module_run.module
    p = m.programme
    d = p.department
    return {RA.MODULE_RUN: module_run.id, RA.MODULE: m.id, RA.PROGRAMME: p.id,
            RA.DEPARTMENT: d.id, RA.FACULTY: d.faculty_id}


def has_role(user, role, module_run=None, student=None, anywhere=False):
    """True if the user holds `role` with a scope that covers the target.

    anywhere=True  -> the role in any scope (used for menus and list pages)
    module_run=... -> the role must cover that module run
    student=...    -> the role must cover that student (tutee scope) or be university-wide
    """
    for a in current_assignments(user):
        if a.group.name != role:
            continue
        if anywhere or a.scope_type == RA.UNIVERSITY:
            return True
        if module_run is not None and _scope_ids(module_run).get(a.scope_type) == a.scope_id:
            return True
        if student is not None and a.scope_type == RA.TUTEE and a.scope_id == student.id:
            return True
    return False


def has_any_role(user, roles, **target):
    return any(has_role(user, r, **target) for r in roles)


def is_enrolled(user, module_run):
    return Enrolment.objects.filter(student=user, module_run=module_run, status="active").exists() \
        and has_role(user, STUDENT, anywhere=True)


def module_runs_for(user, roles):
    """Module runs covered by any of `roles` (for list pages)."""
    q = Q(pk__in=[])
    for a in current_assignments(user):
        if a.group.name not in roles:
            continue
        if a.scope_type == RA.UNIVERSITY:
            return ModuleRun.objects.select_related("module", "term")
        field = {RA.MODULE_RUN: "id", RA.MODULE: "module_id", RA.PROGRAMME: "module__programme_id",
                 RA.DEPARTMENT: "module__programme__department_id",
                 RA.FACULTY: "module__programme__department__faculty_id"}.get(a.scope_type)
        if field:
            q |= Q(**{field: a.scope_id})
    return ModuleRun.objects.filter(q).select_related("module", "term")


def visible_module_runs(user):
    """Module runs a user may open: enrolled (students) or covered by a teaching/oversight role.
    The Exams Officer works from the release queue and grade pages, not course materials (matrix 4.3)."""
    staff = module_runs_for(user, [GUEST, TA, LECTURER, MODULE_LEADER, ACADEMIC_MANAGER, REVIEWER])
    ids = set(staff.values_list("id", flat=True))
    if has_role(user, STUDENT, anywhere=True):
        ids |= set(Enrolment.objects.filter(student=user, status="active").values_list("module_run_id", flat=True))
    return ModuleRun.objects.filter(id__in=ids).select_related("module", "term").order_by("module__code")


# ---------------------------------------------------------------- actions (permission matrix 4.3)

TEACHING = [TA, LECTURER, MODULE_LEADER]


def can_view_module(user, run):
    return is_enrolled(user, run) or has_any_role(
        user, [GUEST, TA, LECTURER, MODULE_LEADER, ACADEMIC_MANAGER, REVIEWER], module_run=run)


def can_manage_materials(user, run):
    return has_any_role(user, TEACHING, module_run=run)


def can_manage_assessments(user, run):
    return has_any_role(user, [LECTURER, MODULE_LEADER], module_run=run)


def can_view_marks(user, run):
    return has_any_role(user, [TA, LECTURER, MODULE_LEADER, ACADEMIC_MANAGER, REVIEWER, EXAMS], module_run=run)


def can_enter_marks(user, run):
    return has_any_role(user, TEACHING, module_run=run)


def can_approve_marks(user, run):
    return has_role(user, MODULE_LEADER, module_run=run)


def can_approve_grade(user, grade):
    """Module Leader of the run approves a draft mark - never one they entered (separation of duties)."""
    return (grade.status == grade.DRAFT and grade.graded_by_id != user.id
            and can_approve_marks(user, grade.submission.assessment.module_run))


def can_decide_change(user, req):
    """Academic Manager covering the module approves or rejects a change - not the person who asked for it."""
    return (req.status == req.REQUESTED and req.requested_by_id != user.id
            and has_role(user, ACADEMIC_MANAGER, module_run=req.grade.submission.assessment.module_run))


def can_apply_change(user, req):
    """Exams Officer applies an approved change - a third person, not the requester or approver."""
    return (req.status == req.APPROVED and user.id not in (req.requested_by_id, req.approved_by_id)
            and has_role(user, EXAMS, module_run=req.grade.submission.assessment.module_run))


def can_release_grades(user, run=None):
    return has_role(user, EXAMS, module_run=run) if run else has_role(user, EXAMS, anywhere=True)


def can_record_attendance(user, run):
    return has_any_role(user, TEACHING, module_run=run)


def can_post_announcement(user, run):
    return has_any_role(user, [LECTURER, MODULE_LEADER, ACADEMIC_MANAGER], module_run=run)


def require(check):
    """Raise 403 (logged by the 403 handler) unless check(request) is true."""
    if not check:
        raise PermissionDenied


def role_required(*roles):
    """View decorator: the user must hold at least one of `roles` in some scope."""
    def deco(view):
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            if not has_any_role(request.user, roles, anywhere=True):
                raise PermissionDenied
            return view(request, *args, **kwargs)
        return wrapper
    return deco
