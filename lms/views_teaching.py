"""Teaching pages: modules, materials, assessments, submissions, marking, attendance, announcements."""
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import Avg, Count, Q
from django.http import FileResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from . import permissions as perm
from .audit import alert_security_officers, audit
from .forms import (AnnouncementForm, AssessmentForm, AttendanceDateForm, GradeChangeForm, MarkForm,
                    MaterialForm, StaffAssignForm, SubmissionForm, TAAssignForm, sha256_of)
from .models import (ACADEMIC_MANAGER, EXAMS, LECTURER, MODULE_LEADER, STUDENT, TA, Announcement, Assessment,
                     Attendance, Enrolment, Grade, GradeChangeRequest, GradeHistory, Hold, Material, ModuleRun,
                     RoleAssignment, Submission, User)
from django.contrib.auth.models import Group

require = perm.require


def dashboard(request):
    runs = perm.visible_module_runs(request.user)
    announcements = Announcement.objects.filter(
        Q(module_run__isnull=True) | Q(module_run__in=runs), published_at__lte=timezone.now()
    ).select_related("module_run__module", "author").order_by("-published_at")[:10]
    holds = Hold.objects.filter(student=request.user, cleared_at__isnull=True)
    return render(request, "lms/dashboard.html", {
        "runs": runs, "announcements": announcements, "holds": holds,
        "roles": sorted(perm.role_names(request.user))})


def module_detail(request, run_id):
    run = get_object_or_404(ModuleRun.objects.select_related("module__programme__department"), pk=run_id)
    require(perm.can_view_module(request.user, run))
    teaching = perm.can_manage_materials(request.user, run)
    materials = run.materials.order_by("-created_at")
    if not teaching:
        materials = materials.filter(visible_from__lte=timezone.now())
    show_assessments = perm.is_enrolled(request.user, run) or perm.can_view_marks(request.user, run)
    staff = RoleAssignment.objects.filter(scope_type=RoleAssignment.MODULE_RUN, scope_id=run.id,
                                          status=RoleAssignment.ACTIVE).select_related("user", "group")
    is_manager = perm.has_role(request.user, ACADEMIC_MANAGER, module_run=run)
    is_leader = perm.has_role(request.user, MODULE_LEADER, module_run=run)
    for s in staff:  # which team members this user may remove (same rule as staff_remove)
        s.removable = s.user_id != request.user.id and (
            (is_manager and s.group.name in (LECTURER, MODULE_LEADER, TA)) or (is_leader and s.group.name == TA))
    return render(request, "lms/module.html", {
        "run": run, "materials": materials, "teaching": teaching,
        "assessments": run.assessments.order_by("due_at") if show_assessments else [],
        "announcements": run.announcements.order_by("-published_at"),
        "can_assess": perm.can_manage_assessments(request.user, run),
        "can_attend": perm.can_record_attendance(request.user, run),
        "can_announce": perm.can_post_announcement(request.user, run),
        "can_assign_ta": is_leader, "can_assign_staff": is_manager,
        "staff": staff, "enrolled_count": run.enrolments.filter(status="active").count(), "now": timezone.now()})


# ---------------------------------------------------------------- materials

def material_new(request, run_id):
    run = get_object_or_404(ModuleRun, pk=run_id)
    require(perm.can_manage_materials(request.user, run))
    form = MaterialForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        m = form.save(commit=False)
        m.module_run, m.created_by = run, request.user
        if m.file:
            m.original_name = request.FILES["file"].name[:255]
        m.save()
        audit(request, "material.create", m, module_run=str(run))
        messages.success(request, "Material added.")
        return redirect("module", run.id)
    return render(request, "lms/form.html", {"form": form, "title": f"Add material to {run}", "upload": True})


def material_edit(request, material_id):
    m = get_object_or_404(Material.objects.select_related("module_run"), pk=material_id)
    require(perm.can_manage_materials(request.user, m.module_run))
    old_file = m.file.name
    form = MaterialForm(request.POST or None, request.FILES or None, instance=m)
    if request.method == "POST" and form.is_valid():
        m = form.save(commit=False)
        if "file" in request.FILES:
            m.original_name = request.FILES["file"].name[:255]
        m.save()
        if old_file and m.file.name != old_file:
            m.file.storage.delete(old_file)  # replaced file is removed, not left behind
        audit(request, "material.update", m)
        messages.success(request, "Material updated.")
        return redirect("module", m.module_run_id)
    return render(request, "lms/form.html", {"form": form, "title": f"Edit material: {m.title}", "upload": True,
                                             "delete_url": reverse("material_delete", args=[m.id])})


@require_POST
def material_delete(request, material_id):
    m = get_object_or_404(Material.objects.select_related("module_run"), pk=material_id)
    require(perm.can_manage_materials(request.user, m.module_run))
    run_id = m.module_run_id
    audit(request, "material.delete", m, title=m.title)
    if m.file:
        m.file.delete(save=False)
    m.delete()
    messages.success(request, "Material deleted.")
    return redirect("module", run_id)


def material_download(request, material_id):
    m = get_object_or_404(Material.objects.select_related("module_run"), pk=material_id)
    require(perm.can_view_module(request.user, m.module_run) and m.file)
    if m.visible_from > timezone.now():
        require(perm.can_manage_materials(request.user, m.module_run))
    return FileResponse(m.file.open("rb"), as_attachment=True, filename=m.original_name or "material")


# ---------------------------------------------------------------- assessments and submissions

def assessment_new(request, run_id):
    run = get_object_or_404(ModuleRun, pk=run_id)
    require(perm.can_manage_assessments(request.user, run))
    form = AssessmentForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        a = form.save(commit=False)
        a.module_run = run
        a.save()
        audit(request, "assessment.create", a)
        return redirect("assessment", a.id)
    return render(request, "lms/form.html", {"form": form, "title": f"New assessment for {run}"})


def assessment_edit(request, assessment_id):
    a = get_object_or_404(Assessment.objects.select_related("module_run"), pk=assessment_id)
    require(perm.can_manage_assessments(request.user, a.module_run))
    form = AssessmentForm(request.POST or None, instance=a)
    if request.method == "POST" and form.is_valid():
        form.save()
        audit(request, "assessment.update", a, due_at=str(a.due_at))
        messages.success(request, "Assessment updated.")
        return redirect("assessment", a.id)
    return render(request, "lms/form.html", {"form": form, "title": f"Edit assessment: {a.title}",
                                             "delete_url": reverse("assessment_delete", args=[a.id])})


@require_POST
def assessment_delete(request, assessment_id):
    a = get_object_or_404(Assessment.objects.select_related("module_run"), pk=assessment_id)
    require(perm.can_manage_assessments(request.user, a.module_run))
    if a.submissions.exists():
        # Student work and marks are records that must be kept, so the database also blocks this (PROTECT).
        messages.error(request, "This assessment has submissions, so it cannot be deleted.")
        return redirect("assessment", a.id)
    run_id = a.module_run_id
    audit(request, "assessment.delete", a, title=a.title)
    a.delete()
    messages.success(request, "Assessment deleted.")
    return redirect("module", run_id)


def _latest_submissions(assessment):
    """Latest attempt per student, with its grade."""
    latest = {}
    for s in assessment.submissions.select_related("student").order_by("attempt_no"):
        latest[s.student_id] = s
    return sorted(latest.values(), key=lambda s: s.student.username)


def assessment_detail(request, assessment_id):
    a = get_object_or_404(Assessment.objects.select_related("module_run__module"), pk=assessment_id)
    run = a.module_run
    enrolled = perm.is_enrolled(request.user, run)
    staff_view = perm.can_view_marks(request.user, run)
    require(enrolled or staff_view)
    ctx = {"a": a, "run": run, "enrolled": enrolled, "staff_view": staff_view,
           "can_edit": perm.can_manage_assessments(request.user, run),
           "can_open_module": perm.can_view_module(request.user, run)}
    if enrolled:
        mine = a.submissions.filter(student=request.user).order_by("-attempt_no")
        on_hold = Hold.objects.filter(student=request.user, cleared_at__isnull=True).exists()
        grade = Grade.objects.filter(submission__in=mine, status=Grade.RELEASED).first()
        ctx.update(mine=mine, grade=None if on_hold else grade, on_hold=on_hold, form=SubmissionForm())
    if staff_view:
        ctx.update(rows=_latest_submissions(a),
                   can_mark=perm.can_enter_marks(request.user, run),
                   can_approve=perm.can_approve_marks(request.user, run),
                   can_release=perm.can_release_grades(request.user, run))
    return render(request, "lms/assessment.html", ctx)


@require_POST
def submit(request, assessment_id):
    a = get_object_or_404(Assessment.objects.select_related("module_run"), pk=assessment_id)
    require(perm.is_enrolled(request.user, a.module_run))
    if a.module_run.status != "open":
        messages.error(request, "This module run is closed, so new submissions are not accepted.")
        return redirect("assessment", a.id)
    form = SubmissionForm(request.POST, request.FILES)
    if not form.is_valid():
        audit(request, "submission.rejected", a, outcome="failed", errors=form.errors.get_json_data())
        for e in form.errors.get("file", []):
            messages.error(request, e)
        return redirect("assessment", a.id)
    f = form.cleaned_data["file"]
    with transaction.atomic():
        attempt = a.submissions.filter(student=request.user).count() + 1
        s = Submission(assessment=a, student=request.user, file=f, original_name=f.name[:255],
                       sha256=sha256_of(f), attempt_no=attempt, is_late=timezone.now() > a.due_at)
        s.save()
    audit(request, "submission.create", s, sha256=s.sha256, late=s.is_late)
    messages.success(request, f"Submitted (attempt {attempt}). Receipt SHA-256: {s.sha256}")
    return redirect("assessment", a.id)


def submission_download(request, submission_id):
    s = get_object_or_404(Submission.objects.select_related("assessment__module_run"), pk=submission_id)
    # Object-level check: the owner, or staff covering this module run. Stops IDOR.
    require(s.student_id == request.user.id or perm.can_view_marks(request.user, s.assessment.module_run))
    return FileResponse(s.file.open("rb"), as_attachment=True, filename=s.original_name)


def _history(grade, old_mark, old_status, user, reason):
    GradeHistory.objects.create(grade=grade, old_mark=old_mark, new_mark=grade.mark, old_status=old_status,
                                new_status=grade.status, changed_by=user, reason=reason)


def mark(request, submission_id):
    s = get_object_or_404(Submission.objects.select_related("assessment__module_run", "student"), pk=submission_id)
    run = s.assessment.module_run
    require(perm.can_enter_marks(request.user, run))
    grade = Grade.objects.filter(submission=s).first()
    if grade and grade.status != Grade.DRAFT:
        messages.error(request, "This mark is approved or released and is locked. Use a grade change request.")
        return redirect("assessment", s.assessment_id)
    initial = {"mark": grade.mark, "feedback": grade.feedback} if grade else None
    form = MarkForm(request.POST or None, initial=initial, max_mark=s.assessment.max_mark)
    if request.method == "POST" and form.is_valid():
        with transaction.atomic():
            old = grade.mark if grade else None
            if grade is None:
                grade = Grade(submission=s, graded_by=request.user)
            grade.mark, grade.feedback, grade.graded_by = form.cleaned_data["mark"], form.cleaned_data["feedback"], request.user
            grade.save()
            _history(grade, old, Grade.DRAFT, request.user, "draft mark entered")
        audit(request, "grade.enter", grade, mark=str(grade.mark))
        messages.success(request, "Draft mark saved.")
        return redirect("assessment", s.assessment_id)
    return render(request, "lms/form.html", {
        "form": form, "title": f"Mark {s.student.username} - {s.assessment.title}",
        "intro": f"File: {s.original_name} (SHA-256 {s.sha256[:16]}...)"})


@require_POST
def approve_grade(request, grade_id):
    g = get_object_or_404(Grade.objects.select_related("submission__assessment__module_run"), pk=grade_id)
    require(perm.can_approve_marks(request.user, g.submission.assessment.module_run))
    if g.status != Grade.DRAFT:
        messages.error(request, "Only draft marks can be approved.")
    elif g.graded_by_id == request.user.id:
        # Separation of duties: the marker cannot approve their own mark.
        audit(request, "grade.approve", g, outcome="denied", reason="approver is the marker")
        messages.error(request, "You entered this mark, so another Module Leader must approve it.")
    else:
        g.status, g.approved_by = Grade.APPROVED, request.user
        g.save()
        _history(g, g.mark, Grade.DRAFT, request.user, "approved (moderated)")
        audit(request, "grade.approve", g)
        messages.success(request, "Mark approved.")
    return redirect("assessment", g.submission.assessment_id)


@require_POST
def release_grades(request, assessment_id):
    a = get_object_or_404(Assessment.objects.select_related("module_run"), pk=assessment_id)
    require(perm.can_release_grades(request.user, a.module_run))
    grades = Grade.objects.filter(submission__assessment=a, status=Grade.APPROVED)
    n = 0
    for g in grades:
        g.status, g.released_at = Grade.RELEASED, timezone.now()
        g.save()
        _history(g, g.mark, Grade.APPROVED, request.user, "released to student")
        n += 1
    audit(request, "grade.release", a, count=n)
    messages.success(request, f"{n} approved mark(s) released and locked.")
    return redirect("assessment", a.id)


def exams_queue(request):
    require(perm.can_release_grades(request.user))
    pending = (Assessment.objects.filter(submissions__grade__status=Grade.APPROVED)
               .annotate(n=Count("submissions__grade")).select_related("module_run__module", "module_run__term"))
    return render(request, "lms/exams.html", {"pending": pending})


# ---------------------------------------------------------------- released grade changes (3 people)

def change_request_new(request, grade_id):
    g = get_object_or_404(Grade.objects.select_related("submission__assessment__module_run"), pk=grade_id)
    require(perm.has_role(request.user, MODULE_LEADER, module_run=g.submission.assessment.module_run)
            and g.status == Grade.RELEASED)
    form = GradeChangeForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        if form.cleaned_data["new_mark"] > g.submission.assessment.max_mark:
            form.add_error("new_mark", "Higher than the maximum mark.")
        else:
            r = GradeChangeRequest.objects.create(grade=g, requested_by=request.user, **form.cleaned_data)
            audit(request, "grade_change.request", r, grade=str(g.id), new_mark=str(r.new_mark))
            messages.success(request, "Change requested. An Academic Manager must approve it.")
            return redirect("change_requests")
    return render(request, "lms/form.html", {"form": form, "title": "Request a change to a released grade",
                                             "intro": f"Current mark: {g.mark}"})


def change_requests(request):
    u = request.user
    require(perm.has_any_role(u, [MODULE_LEADER, ACADEMIC_MANAGER, EXAMS], anywhere=True))
    reqs = GradeChangeRequest.objects.select_related(
        "grade__submission__assessment__module_run__module", "grade__submission__student", "requested_by",
        "approved_by").order_by("-created_at")
    visible = [r for r in reqs if r.requested_by_id == u.id
               or perm.has_role(u, ACADEMIC_MANAGER, module_run=r.grade.submission.assessment.module_run)
               or perm.has_role(u, EXAMS, anywhere=True)]
    for r in visible:  # each person only sees the buttons for their own step
        r.can_decide = perm.can_decide_change(u, r)
        r.can_apply = perm.can_apply_change(u, r)
    return render(request, "lms/change_requests.html", {"reqs": visible})


@require_POST
def change_request_decide(request, req_id, decision):
    r = get_object_or_404(GradeChangeRequest.objects.select_related("grade__submission__assessment__module_run"),
                          pk=req_id)
    u = request.user
    if decision in ("approve", "reject"):
        require(perm.can_decide_change(u, r))
        r.status = r.APPROVED if decision == "approve" else r.REJECTED
        r.approved_by = u
        r.save()
        audit(request, f"grade_change.{decision}", r)
    elif decision == "apply":
        require(perm.can_apply_change(u, r))
        with transaction.atomic():
            g = r.grade
            old = g.mark
            g.mark = r.new_mark
            g.save()
            _history(g, old, g.status, u, f"released grade changed: {r.reason}")
            r.status, r.applied_by = r.APPLIED, u
            r.save()
        audit(request, "grade_change.apply", g, old_mark=str(old), new_mark=str(g.mark))
        alert_security_officers("Grade changed after release",
                                f"Grade {g.id} changed from {old} to {g.mark} by {u.username} "
                                f"(requested by {r.requested_by.username}, approved by {r.approved_by.username}).")
    else:
        raise PermissionDenied
    messages.success(request, f"Request {decision}d.")
    return redirect("change_requests")


# ---------------------------------------------------------------- attendance

def attendance(request, run_id):
    run = get_object_or_404(ModuleRun, pk=run_id)
    require(perm.can_record_attendance(request.user, run))
    students = User.objects.filter(enrolments__module_run=run, enrolments__status="active").order_by("username")
    form = AttendanceDateForm(request.POST or None, initial={"session_date": timezone.localdate()})
    allowed = {k for k, _ in Attendance.STATUS}
    if request.method == "POST" and form.is_valid():
        day = form.cleaned_data["session_date"]
        n = 0
        for s in students:
            status = request.POST.get(f"s_{s.id}")
            if status in allowed:  # only known values are accepted
                Attendance.objects.update_or_create(module_run=run, student=s, session_date=day,
                                                    defaults={"status": status, "recorded_by": request.user})
                n += 1
        audit(request, "attendance.record", run, date=str(day), count=n)
        messages.success(request, f"Attendance saved for {n} student(s).")
        return redirect("module", run.id)
    return render(request, "lms/attendance.html", {"run": run, "students": students, "form": form,
                                                   "statuses": Attendance.STATUS})


# ---------------------------------------------------------------- announcements

def announcement_new(request, run_id=None):
    run = get_object_or_404(ModuleRun, pk=run_id) if run_id else None
    if run:
        require(perm.can_post_announcement(request.user, run))
    else:  # university-wide: Academic Manager with university scope only
        require(any(a.group.name == ACADEMIC_MANAGER and a.scope_type == RoleAssignment.UNIVERSITY
                    for a in perm.current_assignments(request.user)))
    form = AnnouncementForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        ann = form.save(commit=False)
        ann.module_run, ann.author = run, request.user
        ann.save()  # body is shown with Django auto-escaping, so HTML/script is displayed as text
        audit(request, "announcement.create", ann)
        return redirect("module", run.id) if run else redirect("dashboard")
    return render(request, "lms/form.html", {"form": form, "title": f"Announcement {'for ' + str(run) if run else '(university-wide)'}"})


# ---------------------------------------------------------------- module leader assigns TAs

def assign_ta(request, run_id):
    run = get_object_or_404(ModuleRun, pk=run_id)
    require(perm.has_role(request.user, MODULE_LEADER, module_run=run))
    form = TAAssignForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        ta = form.cleaned_data["user"]
        if ta == request.user:
            form.add_error("user", "You cannot assign a role to yourself.")
        else:
            ra = RoleAssignment.objects.create(user=ta, group=Group.objects.get(name=TA),
                                               scope_type=RoleAssignment.MODULE_RUN, scope_id=run.id,
                                               granted_by=request.user)
            audit(request, "role.assign", ra, role=TA, target=ta.username, scope=str(run))
            messages.success(request, f"{ta.username} is now a TA on {run}.")
            return redirect("module", run.id)
    return render(request, "lms/form.html", {"form": form, "title": f"Assign a teaching assistant to {run}"})


# ---------------------------------------------------------------- academic manager assigns module staff

def assign_staff(request, run_id):
    """Academic Manager assigns a Lecturer or Module Leader to a module run in their scope.
    Active at once: the Academic Manager is the approving authority for staff roles."""
    run = get_object_or_404(ModuleRun, pk=run_id)
    require(perm.has_role(request.user, ACADEMIC_MANAGER, module_run=run))
    form = StaffAssignForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        person, role = form.cleaned_data["user"], form.cleaned_data["role"]
        if person == request.user:
            form.add_error("user", "You cannot assign a role to yourself.")
        else:
            ra = RoleAssignment.objects.create(user=person, group=Group.objects.get(name=role),
                                               scope_type=RoleAssignment.MODULE_RUN, scope_id=run.id,
                                               granted_by=request.user, approved_by=None)
            audit(request, "role.assign", ra, role=role, target=person.username, scope=str(run))
            messages.success(request, f"{person.username} is now {role} on {run}.")
            return redirect("module", run.id)
    return render(request, "lms/form.html", {"form": form, "title": f"Assign teaching staff to {run}"})


@require_POST
def staff_remove(request, ra_id):
    """Remove someone from a module run's teaching team.
    Academic Managers may remove Lecturers, Module Leaders and TAs; Module Leaders may remove TAs."""
    ra = get_object_or_404(RoleAssignment.objects.select_related("group", "user"), pk=ra_id,
                           scope_type=RoleAssignment.MODULE_RUN, status=RoleAssignment.ACTIVE)
    run = get_object_or_404(ModuleRun, pk=ra.scope_id)
    allowed = perm.has_role(request.user, ACADEMIC_MANAGER, module_run=run) and \
        ra.group.name in (LECTURER, MODULE_LEADER, TA)
    allowed = allowed or (perm.has_role(request.user, MODULE_LEADER, module_run=run) and ra.group.name == TA)
    require(allowed and ra.user != request.user)
    ra.status = RoleAssignment.REVOKED
    ra.save(update_fields=["status", "updated_at"])
    audit(request, "role.revoke", ra, role=ra.group.name, target=ra.user.username, scope=str(run))
    messages.success(request, f"{ra.user.username} removed as {ra.group.name}.")
    return redirect("module", run.id)


# ---------------------------------------------------------------- student and tutor views

def my_grades(request):
    require(perm.has_role(request.user, STUDENT, anywhere=True))
    on_hold = Hold.objects.filter(student=request.user, cleared_at__isnull=True).exists()
    grades = [] if on_hold else Grade.objects.filter(
        submission__student=request.user, status=Grade.RELEASED).select_related(
        "submission__assessment__module_run__module").order_by("-released_at")
    attendance_rows = Attendance.objects.filter(student=request.user).select_related(
        "module_run__module").order_by("-session_date")
    return render(request, "lms/my_grades.html", {"grades": grades, "on_hold": on_hold,
                                                  "attendance": attendance_rows})


def tutees(request):
    """Personal tutor view: progress of the lecturer's own tutees only (tutee scope)."""
    tutee_ids = [a.scope_id for a in perm.current_assignments(request.user)
                 if a.group.name == LECTURER and a.scope_type == RoleAssignment.TUTEE]
    require(tutee_ids)
    rows = []
    for s in User.objects.filter(id__in=tutee_ids).order_by("username"):
        att = Attendance.objects.filter(student=s)
        present = att.filter(status__in=["present", "late"]).count()
        rows.append({"student": s,
                     "avg": Grade.objects.filter(submission__student=s, status=Grade.RELEASED).aggregate(
                         v=Avg("mark"))["v"],
                     "attendance": f"{present}/{att.count()}" if att.exists() else "-"})
    return render(request, "lms/tutees.html", {"rows": rows})


def reports(request):
    """Academic Manager: read-only statistics for module runs in their scope."""
    require(perm.has_role(request.user, ACADEMIC_MANAGER, anywhere=True))
    rows = []
    for run in perm.module_runs_for(request.user, [ACADEMIC_MANAGER]):
        att = Attendance.objects.filter(module_run=run)
        rows.append({
            "run": run, "students": run.enrolments.filter(status="active").count(),
            "submissions": Submission.objects.filter(assessment__module_run=run).count(),
            "avg": Grade.objects.filter(submission__assessment__module_run=run, status=Grade.RELEASED)
            .aggregate(v=Avg("mark"))["v"],
            "attendance": (f"{100 * att.filter(status__in=['present', 'late']).count() // att.count()}%"
                           if att.exists() else "-")})
    can_post_university = any(a.group.name == ACADEMIC_MANAGER and a.scope_type == RoleAssignment.UNIVERSITY
                              for a in perm.current_assignments(request.user))  # same rule as announcement_new
    return render(request, "lms/reports.html", {"rows": rows, "can_post_university": can_post_university})
