"""Administration pages: users and roles (IT Administrator), approvals (Academic Manager),
students and enrolments (Registry), holds (Student Services), audit log (Security Officer)."""
from django.contrib import messages
from django.contrib.auth.models import Group
from django.core.exceptions import PermissionDenied
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST
from django_otp.plugins.otp_totp.models import TOTPDevice

from . import permissions as perm
from .audit import audit
from .forms import STRUCTURE_FORMS, EnrolForm, HoldForm, NewUserForm, RoleAssignmentForm
from .views_auth import notify_user
from .models import (ACADEMIC_MANAGER, GUEST, IT_ADMIN, REGISTRY, SECURITY, STAFF_ROLES, STUDENT, STUDENT_SERVICES,
                     AuditLog, Department, Enrolment, Faculty, Hold, Module, ModuleRun, Programme, RoleAssignment,
                     Term, User)

RA = RoleAssignment
require = perm.require


# ---------------------------------------------------------------- IT Administrator

@perm.role_required(IT_ADMIN)
def users(request):
    q = request.GET.get("q", "").strip()[:50]
    qs = User.objects.order_by("username")
    if q:
        qs = qs.filter(username__icontains=q) | qs.filter(last_name__icontains=q)
    return render(request, "lms/users.html", {"users": qs[:200], "q": q})


@perm.role_required(IT_ADMIN)
def user_new(request):
    form = NewUserForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        u = form.save()
        audit(request, "user.create", u, target=u.username)
        messages.success(request, f"Account {u.username} created. Assign a role next.")
        return redirect("role_assign")
    return render(request, "lms/form.html", {"form": form, "title": "Create account"})


@perm.role_required(IT_ADMIN)
def user_detail(request, user_id):
    u = get_object_or_404(User, pk=user_id)
    own = u == request.user  # nobody changes their own account or roles - another administrator must
    return render(request, "lms/user_detail.html", {
        "u": u, "assignments": u.role_assignments.select_related("group").order_by("-created_at"),
        "has_mfa": TOTPDevice.objects.filter(user=u, confirmed=True).exists(),
        "own": own, "can_toggle": not own and not u.is_superuser})


@require_POST
@perm.role_required(IT_ADMIN)
def user_toggle(request, user_id):
    u = get_object_or_404(User, pk=user_id)
    if u == request.user or u.is_superuser:
        raise PermissionDenied  # cannot disable yourself or the break-glass account
    u.is_active = not u.is_active
    u.save(update_fields=["is_active"])
    audit(request, "user.enable" if u.is_active else "user.disable", u, target=u.username)
    messages.success(request, f"{u.username} {'enabled' if u.is_active else 'disabled'}.")
    return redirect("user_detail", u.id)


@require_POST
@perm.role_required(IT_ADMIN)
def mfa_reset(request, user_id):
    u = get_object_or_404(User, pk=user_id)
    if u == request.user:
        raise PermissionDenied
    TOTPDevice.objects.filter(user=u).delete()
    audit(request, "mfa.reset", u, target=u.username)
    notify_user(u, "Your MFA was reset", "The authenticator app on your SecureLearn account was reset by IT. "
                                         "If you did not ask for this, contact IT support now.")
    messages.success(request, f"MFA reset for {u.username}; they must enrol again at next login. "
                              "Identity must be checked by the service desk first.")
    return redirect("user_detail", u.id)


@perm.role_required(IT_ADMIN)
def role_assign(request):
    form = RoleAssignmentForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        d = form.cleaned_data
        if d["user"] == request.user:
            form.add_error("user", "You cannot assign a role to yourself.")
        else:
            # Staff roles start as 'pending' until an Academic Manager approves them.
            pending = d["role"].name not in (STUDENT, GUEST)
            ra = RA.objects.create(user=d["user"], group=d["role"], scope_type=d["scope_type"],
                                   scope_id=d["scope_id"], expires_at=d["expires_at"], granted_by=request.user,
                                   status=RA.PENDING if pending else RA.ACTIVE)
            audit(request, "role.assign", ra, role=d["role"].name, target=d["user"].username,
                  scope=d["scope_type"], status=ra.status)
            messages.success(request, f"{d['role'].name} assigned to {d['user'].username}"
                                      + (" - waiting for Academic Manager approval." if pending else "."))
            return redirect("user_detail", d["user"].id)
    return render(request, "lms/form.html", {"form": form, "title": "Assign a role"})


@require_POST
def role_revoke(request, ra_id):
    ra = get_object_or_404(RA.objects.select_related("user", "group"), pk=ra_id)
    require(perm.has_role(request.user, IT_ADMIN, anywhere=True) and ra.user != request.user)
    ra.status = RA.REVOKED
    ra.save(update_fields=["status", "updated_at"])
    audit(request, "role.revoke", ra, role=ra.group.name, target=ra.user.username)
    return redirect("user_detail", ra.user_id)


# ---------------------------------------------------------------- Academic Manager approvals

def _can_approve_assignment(user, ra):
    """Any Academic Manager approves waiting staff roles (never one they granted or one for themselves)."""
    return perm.has_role(user, ACADEMIC_MANAGER, anywhere=True)


def approvals(request):
    require(perm.has_role(request.user, ACADEMIC_MANAGER, anywhere=True))
    pending = [ra for ra in RA.objects.filter(status=RA.PENDING).select_related("user", "group", "granted_by")
               if _can_approve_assignment(request.user, ra)]
    for ra in pending:  # nobody decides a role they granted or a role for themselves
        ra.can_decide = request.user.id not in (ra.granted_by_id, ra.user_id)
    return render(request, "lms/approvals.html", {"pending": pending})


@require_POST
def approval_decide(request, ra_id, decision):
    ra = get_object_or_404(RA.objects.select_related("user", "group"), pk=ra_id, status=RA.PENDING)
    require(_can_approve_assignment(request.user, ra) and decision in ("approve", "reject"))
    if request.user.id in (ra.granted_by_id, ra.user_id):
        raise PermissionDenied  # cannot approve a role you granted or a role for yourself
    ra.status = RA.ACTIVE if decision == "approve" else RA.REVOKED
    ra.approved_by = request.user
    ra.save()
    audit(request, f"role.{decision}", ra, role=ra.group.name, target=ra.user.username)
    return redirect("approvals")


# ---------------------------------------------------------------- Registry Officer

@perm.role_required(REGISTRY)
def registry(request):
    students = User.objects.filter(role_assignments__group__name=STUDENT,
                                   role_assignments__status=RA.ACTIVE).distinct().order_by("username")
    enrolments = Enrolment.objects.select_related("student", "module_run__module", "module_run__term").order_by(
        "module_run__module__code", "student__username")
    return render(request, "lms/registry.html", {"students": students, "enrolments": enrolments})


@perm.role_required(REGISTRY)
def student_new(request):
    form = NewUserForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        u = form.save()
        RA.objects.create(user=u, group=Group.objects.get(name=STUDENT), granted_by=request.user)
        audit(request, "student.create", u, target=u.username)
        messages.success(request, f"Student {u.username} created.")
        return redirect("registry")
    return render(request, "lms/form.html", {"form": form, "title": "Create student record"})


@perm.role_required(REGISTRY)
def enrol(request):
    form = EnrolForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        s, run = form.cleaned_data["student"], form.cleaned_data["module_run"]
        if Hold.objects.filter(student=s, cleared_at__isnull=True).exists():
            form.add_error("student", "This student has an active hold, so new enrolment is blocked.")
        else:
            e, _ = Enrolment.objects.update_or_create(student=s, module_run=run, defaults={"status": "active"})
            audit(request, "enrolment.create", e, student=s.username, module_run=str(run))
            messages.success(request, f"{s.username} enrolled on {run}.")
            return redirect("registry")
    return render(request, "lms/form.html", {"form": form, "title": "Enrol a student"})


@perm.role_required(REGISTRY)
def structure(request):
    """Academic structure: faculties, departments, programmes, modules, terms and module runs."""
    return render(request, "lms/structure.html", {
        "faculties": Faculty.objects.order_by("code"),
        "departments": Department.objects.select_related("faculty").order_by("code"),
        "programmes": Programme.objects.select_related("department").order_by("code"),
        "modules": Module.objects.select_related("programme").order_by("code"),
        "terms": Term.objects.order_by("-start_date"),
        "runs": ModuleRun.objects.select_related("module", "term").order_by("module__code"),
        "kinds": STRUCTURE_FORMS})


@perm.role_required(REGISTRY)
def structure_new(request, kind):
    if kind not in STRUCTURE_FORMS:  # only whitelisted types can be created
        raise Http404
    label, form_class = STRUCTURE_FORMS[kind]
    form = form_class(request.POST or None)
    if request.method == "POST" and form.is_valid():
        obj = form.save()
        audit(request, "structure.create", obj, kind=kind, name=str(obj))
        messages.success(request, f"{label} '{obj}' created.")
        return redirect("structure")
    return render(request, "lms/form.html", {"form": form, "title": f"New {label.lower()}"})


@require_POST
@perm.role_required(REGISTRY)
def run_toggle(request, run_id):
    run = get_object_or_404(ModuleRun, pk=run_id)
    run.status = "closed" if run.status == "open" else "open"
    run.save(update_fields=["status", "updated_at"])
    audit(request, "module_run.status", run, status=run.status)
    return redirect("structure")


@require_POST
@perm.role_required(REGISTRY)
def withdraw(request, enrolment_id):
    e = get_object_or_404(Enrolment, pk=enrolment_id)
    e.status = "withdrawn"
    e.save(update_fields=["status", "updated_at"])
    audit(request, "enrolment.withdraw", e)
    return redirect("registry")


# ---------------------------------------------------------------- Student Services Officer

@perm.role_required(STUDENT_SERVICES)
def holds(request):
    form = HoldForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        h = form.save(commit=False)
        h.placed_by = request.user
        h.save()
        audit(request, "hold.place", h, student=h.student.username, type=h.type)
        return redirect("holds")
    active = Hold.objects.filter(cleared_at__isnull=True).select_related("student", "placed_by")
    return render(request, "lms/holds.html", {"form": form, "holds": active})


@require_POST
@perm.role_required(STUDENT_SERVICES)
def hold_clear(request, hold_id):
    h = get_object_or_404(Hold, pk=hold_id, cleared_at__isnull=True)
    h.cleared_at, h.cleared_by = timezone.now(), request.user
    h.save()
    audit(request, "hold.clear", h, student=h.student.username)
    return redirect("holds")


# ---------------------------------------------------------------- Security Officer

@perm.role_required(SECURITY)
def audit_log(request):
    """Read-only view of the append-only audit log, with simple filters."""
    qs = AuditLog.objects.select_related("actor")
    action = request.GET.get("action", "").strip()[:50]
    outcome = request.GET.get("outcome", "")
    who = request.GET.get("user", "").strip()[:20]
    if action:
        qs = qs.filter(action__startswith=action)
    if outcome in ("success", "denied", "failed"):
        qs = qs.filter(outcome=outcome)
    if who:
        qs = qs.filter(actor__username=who)
    return render(request, "lms/audit.html", {"entries": qs[:300], "action": action, "outcome": outcome, "who": who})


def _scope_name(ra):
    """Readable name of a role assignment's scope (module run, module, department ...)."""
    model = {RA.MODULE_RUN: ModuleRun, RA.MODULE: Module, RA.PROGRAMME: Programme, RA.DEPARTMENT: Department,
             RA.FACULTY: Faculty, RA.TUTEE: User}.get(ra.scope_type)
    obj = model.objects.filter(pk=ra.scope_id).first() if model else None
    return f"{ra.get_scope_type_display()}: {obj}" if obj else ra.get_scope_type_display()


@perm.role_required(SECURITY)
def access_review(request):
    """Read-only access review: every current role, with the points a reviewer should question."""
    now = timezone.now()
    with_mfa = set(TOTPDevice.objects.filter(confirmed=True).values_list("user_id", flat=True))
    rows = []
    for ra in RA.objects.exclude(status=RA.REVOKED).select_related("user", "group", "granted_by", "approved_by")             .order_by("user__username", "group__name"):
        flags = []
        if ra.status == RA.PENDING:
            flags.append("waiting for approval")
        if not ra.user.is_active:
            flags.append("account disabled")
        if ra.expires_at and ra.expires_at <= now:
            flags.append("expired")
        elif ra.expires_at and (ra.expires_at - now).days < 30:
            flags.append("expires within 30 days")
        if ra.group.name in STAFF_ROLES and ra.user_id not in with_mfa:
            flags.append("staff role without MFA set up")
        rows.append({"ra": ra, "scope": _scope_name(ra), "flags": flags})
    audit(request, "access_review.view", count=len(rows))
    return render(request, "lms/access_review.html", {"rows": rows, "flagged": sum(1 for r in rows if r["flags"])})
