"""SecureLearn data model (Milestone 1, Section 5).

Custom tables use UUID primary keys so record IDs cannot be guessed (stops IDOR by enumeration).
Roles are Django Groups; RoleAssignment adds the scope (where a role applies).
"""
import uuid

from django.conf import settings
from django.contrib.auth.models import AbstractUser, Group
from django.core.validators import MaxValueValidator, MinValueValidator, RegexValidator
from django.db import models
from django.db.models import F, Q
from django.utils import timezone

# ---------------------------------------------------------------- roles

STUDENT = "Student"
GUEST = "Guest"
TA = "Teaching Assistant"
LECTURER = "Lecturer"
MODULE_LEADER = "Module Leader"
ACADEMIC_MANAGER = "Academic Manager"
REGISTRY = "Registry Officer"
EXAMS = "Exams Officer"
STUDENT_SERVICES = "Student Services Officer"
REVIEWER = "Reviewer"
IT_ADMIN = "IT Administrator"
SECURITY = "Security Officer"

ALL_ROLES = [STUDENT, GUEST, TA, LECTURER, MODULE_LEADER, ACADEMIC_MANAGER, REGISTRY,
             EXAMS, STUDENT_SERVICES, REVIEWER, IT_ADMIN, SECURITY]
# Every role except Student and Guest is a staff role: staff must use MFA.
STAFF_ROLES = [r for r in ALL_ROLES if r not in (STUDENT, GUEST)]


class TimeStamped(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        abstract = True


class User(AbstractUser):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    # The login name is the university ID (e.g. S1001, L2001).
    username = models.CharField(
        "university ID", max_length=20, unique=True, db_column="university_id",
        validators=[RegexValidator(r"^[A-Za-z0-9]{3,20}$", "Letters and digits only.")],
    )
    email = models.EmailField(unique=True)

    def __str__(self):
        return f"{self.get_full_name() or self.username} ({self.username})"

    class Meta:
        db_table = "users"


class RoleAssignment(TimeStamped):
    UNIVERSITY, FACULTY, DEPARTMENT, PROGRAMME, MODULE, MODULE_RUN, TUTEE = (
        "university", "faculty", "department", "programme", "module", "module_run", "tutee")
    SCOPE_CHOICES = [(s, s.replace("_", " ").title()) for s in
                     (UNIVERSITY, FACULTY, DEPARTMENT, PROGRAMME, MODULE, MODULE_RUN, TUTEE)]
    PENDING, ACTIVE, REVOKED = "pending", "active", "revoked"
    STATUS_CHOICES = [(PENDING, "Pending approval"), (ACTIVE, "Active"), (REVOKED, "Revoked")]

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="role_assignments")
    group = models.ForeignKey(Group, on_delete=models.PROTECT, verbose_name="role")
    scope_type = models.CharField(max_length=20, choices=SCOPE_CHOICES, default=UNIVERSITY)
    scope_id = models.UUIDField(null=True, blank=True)
    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default=ACTIVE)
    granted_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="+")
    approved_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                    on_delete=models.SET_NULL, related_name="+")
    expires_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "role_assignments"
        constraints = [
            # Separation of duties: nobody approves a role they granted.
            models.CheckConstraint(
                condition=Q(approved_by__isnull=True) | Q(granted_by__isnull=True) | ~Q(approved_by=F("granted_by")),
                name="role_approver_not_granter"),
        ]

    def is_current(self):
        return self.status == self.ACTIVE and (self.expires_at is None or self.expires_at > timezone.now())

    def __str__(self):
        return f"{self.user.username}: {self.group.name} ({self.scope_type})"


# ---------------------------------------------------------------- academic structure

class Faculty(TimeStamped):
    code = models.CharField(max_length=10, unique=True)
    name = models.CharField(max_length=100)

    class Meta:
        db_table = "faculties"
        verbose_name_plural = "faculties"

    def __str__(self):
        return self.name


class Department(TimeStamped):
    faculty = models.ForeignKey(Faculty, on_delete=models.PROTECT)
    code = models.CharField(max_length=10, unique=True)
    name = models.CharField(max_length=100)

    def __str__(self):
        return self.name

    class Meta:
        db_table = "departments"


class Programme(TimeStamped):
    department = models.ForeignKey(Department, on_delete=models.PROTECT)
    code = models.CharField(max_length=10, unique=True)
    name = models.CharField(max_length=100)

    def __str__(self):
        return f"{self.code} {self.name}"

    class Meta:
        db_table = "programmes"


class Module(TimeStamped):
    programme = models.ForeignKey(Programme, on_delete=models.PROTECT)
    code = models.CharField(max_length=12, unique=True)
    title = models.CharField(max_length=120)
    credits = models.PositiveSmallIntegerField(default=15)
    level = models.PositiveSmallIntegerField(default=4, validators=[MinValueValidator(3), MaxValueValidator(7)])

    def __str__(self):
        return f"{self.code} {self.title}"

    class Meta:
        db_table = "modules"


class Term(TimeStamped):
    name = models.CharField(max_length=40, unique=True)
    start_date = models.DateField()
    end_date = models.DateField()

    def __str__(self):
        return self.name

    class Meta:
        db_table = "terms"


class ModuleRun(TimeStamped):
    module = models.ForeignKey(Module, on_delete=models.PROTECT)
    term = models.ForeignKey(Term, on_delete=models.PROTECT)
    status = models.CharField(max_length=10, choices=[("open", "Open"), ("closed", "Closed")], default="open")

    class Meta:
        db_table = "module_runs"
        unique_together = [("module", "term")]

    def __str__(self):
        return f"{self.module.code} {self.term.name}"


class Enrolment(TimeStamped):
    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="enrolments")
    module_run = models.ForeignKey(ModuleRun, on_delete=models.PROTECT, related_name="enrolments")
    status = models.CharField(max_length=10, choices=[("active", "Active"), ("withdrawn", "Withdrawn")],
                              default="active")

    class Meta:
        db_table = "enrolments"
        unique_together = [("student", "module_run")]


# ---------------------------------------------------------------- files

def private_upload_path(instance, filename):
    """Store uploads under a random name; the original name is kept only in the database."""
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else "bin"
    return f"{instance.__class__.__name__.lower()}/{uuid.uuid4().hex}.{ext}"


class Material(TimeStamped):
    module_run = models.ForeignKey(ModuleRun, on_delete=models.CASCADE, related_name="materials")
    title = models.CharField(max_length=120)
    file = models.FileField(upload_to=private_upload_path, blank=True)
    original_name = models.CharField(max_length=255, blank=True)
    url = models.URLField(blank=True)
    visible_from = models.DateTimeField(default=timezone.now)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)

    class Meta:
        db_table = "materials"


class Assessment(TimeStamped):
    module_run = models.ForeignKey(ModuleRun, on_delete=models.CASCADE, related_name="assessments")
    title = models.CharField(max_length=120)
    brief = models.TextField(blank=True)
    weight = models.PositiveSmallIntegerField(default=100)
    max_mark = models.DecimalField(max_digits=5, decimal_places=2, default=100)
    due_at = models.DateTimeField()

    class Meta:
        db_table = "assessments"
        constraints = [models.CheckConstraint(condition=Q(weight__gte=0) & Q(weight__lte=100),
                                              name="assessment_weight_0_100")]

    def __str__(self):
        return self.title


class Submission(TimeStamped):
    assessment = models.ForeignKey(Assessment, on_delete=models.PROTECT, related_name="submissions")
    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="submissions")
    file = models.FileField(upload_to=private_upload_path)
    original_name = models.CharField(max_length=255)
    sha256 = models.CharField(max_length=64)
    attempt_no = models.PositiveSmallIntegerField(default=1)
    submitted_at = models.DateTimeField(default=timezone.now)
    is_late = models.BooleanField(default=False)

    class Meta:
        db_table = "submissions"
        unique_together = [("assessment", "student", "attempt_no")]


class Grade(TimeStamped):
    DRAFT, APPROVED, RELEASED = "draft", "approved", "released"
    submission = models.OneToOneField(Submission, on_delete=models.PROTECT, related_name="grade")
    mark = models.DecimalField(max_digits=5, decimal_places=2)
    feedback = models.TextField(blank=True)
    status = models.CharField(max_length=10, default=DRAFT,
                              choices=[(DRAFT, "Draft"), (APPROVED, "Approved"), (RELEASED, "Released")])
    graded_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    approved_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                    on_delete=models.PROTECT, related_name="+")
    released_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "grades"
        constraints = [
            models.CheckConstraint(condition=Q(mark__gte=0), name="grade_mark_not_negative"),
            # Separation of duties enforced by the database itself.
            models.CheckConstraint(condition=Q(approved_by__isnull=True) | ~Q(approved_by=F("graded_by")),
                                   name="grade_approver_not_grader"),
        ]


class AppendOnly(models.Model):
    """Rows can be added but never changed or deleted by the application.
    The database account used by the app also has UPDATE/DELETE revoked (see secure_db command)."""

    class Meta:
        abstract = True

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise PermissionError(f"{self.__class__.__name__} rows are append-only")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise PermissionError(f"{self.__class__.__name__} rows are append-only")


class GradeHistory(AppendOnly):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    grade = models.ForeignKey(Grade, on_delete=models.PROTECT, related_name="history")
    old_mark = models.DecimalField(max_digits=5, decimal_places=2, null=True)
    new_mark = models.DecimalField(max_digits=5, decimal_places=2)
    old_status = models.CharField(max_length=10, blank=True)
    new_status = models.CharField(max_length=10)
    changed_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    reason = models.CharField(max_length=255)
    changed_at = models.DateTimeField(default=timezone.now)

    class Meta:
        db_table = "grade_history"


class GradeChangeRequest(TimeStamped):
    """Changing a released grade needs three different people: request, approve, apply."""
    REQUESTED, APPROVED, APPLIED, REJECTED = "requested", "approved", "applied", "rejected"
    grade = models.ForeignKey(Grade, on_delete=models.PROTECT, related_name="change_requests")
    new_mark = models.DecimalField(max_digits=5, decimal_places=2, validators=[MinValueValidator(0)])
    reason = models.CharField(max_length=255)
    status = models.CharField(max_length=10, default=REQUESTED, choices=[
        (REQUESTED, "Requested"), (APPROVED, "Approved"), (APPLIED, "Applied"), (REJECTED, "Rejected")])
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    approved_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                    on_delete=models.PROTECT, related_name="+")
    applied_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.PROTECT, related_name="+")

    class Meta:
        db_table = "grade_change_requests"


class Attendance(TimeStamped):
    STATUS = [("present", "Present"), ("late", "Late"), ("absent", "Absent"), ("excused", "Excused")]
    module_run = models.ForeignKey(ModuleRun, on_delete=models.CASCADE, related_name="attendance")
    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="attendance")
    session_date = models.DateField()
    status = models.CharField(max_length=10, choices=STATUS)
    recorded_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")

    class Meta:
        db_table = "attendance"
        unique_together = [("module_run", "student", "session_date")]


class Announcement(TimeStamped):
    module_run = models.ForeignKey(ModuleRun, null=True, blank=True, on_delete=models.CASCADE,
                                   related_name="announcements")  # null = university-wide
    title = models.CharField(max_length=120)
    body = models.TextField(max_length=5000)
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    published_at = models.DateTimeField(default=timezone.now)

    class Meta:
        db_table = "announcements"


class Hold(TimeStamped):
    TYPES = [("financial", "Financial"), ("disciplinary", "Disciplinary"), ("welfare", "Welfare")]
    student = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="holds")
    type = models.CharField(max_length=15, choices=TYPES)
    reason = models.CharField(max_length=255)
    placed_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    cleared_at = models.DateTimeField(null=True, blank=True)
    cleared_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.PROTECT, related_name="+")

    class Meta:
        db_table = "holds"


class AuditLog(AppendOnly):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    # PROTECT: accounts are disabled, never deleted, so audit rows always keep their actor.
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                              on_delete=models.PROTECT, related_name="+")
    action = models.CharField(max_length=50)       # e.g. grade.release, login.failed
    entity_type = models.CharField(max_length=50, blank=True)
    entity_id = models.CharField(max_length=64, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    outcome = models.CharField(max_length=10)      # success / denied / failed
    details = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(default=timezone.now, db_index=True)

    class Meta:
        db_table = "audit_logs"
        ordering = ["-created_at"]
