"""Forms: every field is validated on the server (type, length, allowed values)."""
import hashlib

from django import forms
from django.conf import settings
from django.contrib.auth.models import Group
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator

from .models import (ALL_ROLES, Announcement, Assessment, Department, Faculty, Hold, Material, Module, ModuleRun,
                     Programme, RoleAssignment, Term, User)

# ---------------------------------------------------------------- secure file upload (Milestone 1, 7.2)

# Allow-list: extension -> the file's first bytes ("magic number"). DOCX/PPTX/ZIP are ZIP containers.
ALLOWED_FILES = {
    "pdf": [b"%PDF-"],
    "docx": [b"PK\x03\x04"],
    "pptx": [b"PK\x03\x04"],
    "zip": [b"PK\x03\x04"],
}


def validate_upload(f):
    """Reject anything not on the allow-list, too big, or whose content does not match its extension."""
    name = f.name or ""
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in ALLOWED_FILES:
        raise ValidationError("Only PDF, DOCX, PPTX or ZIP files are allowed.")
    if f.size > settings.MAX_UPLOAD_BYTES:
        raise ValidationError(f"File is larger than {settings.MAX_UPLOAD_BYTES // (1024 * 1024)} MB.")
    head = f.read(8)
    f.seek(0)
    if not any(head.startswith(magic) for magic in ALLOWED_FILES[ext]):
        raise ValidationError("File content does not match its type.")
    return f


def sha256_of(f):
    h = hashlib.sha256()
    for chunk in f.chunks():
        h.update(chunk)
    f.seek(0)
    return h.hexdigest()


# ---------------------------------------------------------------- authentication

class TOTPForm(forms.Form):
    token = forms.RegexField(regex=r"^\d{6}$", max_length=6, label="6-digit code",
                             error_messages={"invalid": "Enter the 6-digit code from your app."},
                             widget=forms.TextInput(attrs={"autocomplete": "one-time-code", "inputmode": "numeric"}))


# ---------------------------------------------------------------- teaching

class MaterialForm(forms.ModelForm):
    file = forms.FileField(required=False, validators=[validate_upload])

    class Meta:
        model = Material
        fields = ["title", "file", "url", "visible_from"]
        widgets = {"visible_from": forms.DateTimeInput(attrs={"type": "datetime-local"})}

    def clean(self):
        data = super().clean()
        if not data.get("file") and not data.get("url"):
            raise ValidationError("Upload a file or give a link.")
        return data


class AssessmentForm(forms.ModelForm):
    class Meta:
        model = Assessment
        fields = ["title", "brief", "weight", "max_mark", "due_at"]
        widgets = {"due_at": forms.DateTimeInput(attrs={"type": "datetime-local"})}

    def clean_weight(self):
        w = self.cleaned_data["weight"]
        if not 0 <= w <= 100:
            raise ValidationError("Weight must be between 0 and 100.")
        return w


class SubmissionForm(forms.Form):
    file = forms.FileField(validators=[validate_upload])


class MarkForm(forms.Form):
    mark = forms.DecimalField(min_value=0, max_digits=5, decimal_places=2)
    feedback = forms.CharField(widget=forms.Textarea(attrs={"rows": 4}), max_length=5000, required=False)

    def __init__(self, *args, max_mark=100, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["mark"].validators.append(MaxValueValidator(max_mark))
        self.fields["mark"].help_text = f"Out of {max_mark}."


class GradeChangeForm(forms.Form):
    new_mark = forms.DecimalField(min_value=0, max_digits=5, decimal_places=2)
    reason = forms.CharField(max_length=255)


class AttendanceDateForm(forms.Form):
    session_date = forms.DateField(widget=forms.DateInput(attrs={"type": "date"}))


class AnnouncementForm(forms.ModelForm):
    class Meta:
        model = Announcement
        fields = ["title", "body"]


# ---------------------------------------------------------------- administration

class NewUserForm(forms.ModelForm):
    password = forms.CharField(widget=forms.PasswordInput, help_text="At least 12 characters.")

    class Meta:
        model = User
        fields = ["username", "first_name", "last_name", "email"]

    def clean_password(self):
        pw = self.cleaned_data["password"]
        validate_password(pw)
        return pw

    def save(self, commit=True):
        user = super().save(commit=False)
        user.set_password(self.cleaned_data["password"])  # stored as an Argon2id hash only
        if commit:
            user.save()
        return user


SCOPE_HELP = "Leave the scope target empty for university-wide."


class RoleAssignmentForm(forms.Form):
    user = forms.ModelChoiceField(queryset=User.objects.filter(is_active=True).order_by("username"))
    role = forms.ModelChoiceField(queryset=Group.objects.filter(name__in=ALL_ROLES).order_by("name"))
    scope_type = forms.ChoiceField(choices=RoleAssignment.SCOPE_CHOICES)
    module_run = forms.ModelChoiceField(queryset=ModuleRun.objects.select_related("module", "term"),
                                        required=False, help_text="Needed for module-run scope.")
    scope_id = forms.UUIDField(required=False, help_text="ID of the faculty/department/programme/module/tutee.")
    expires_at = forms.DateTimeField(required=False, widget=forms.DateTimeInput(attrs={"type": "datetime-local"}),
                                     help_text="Required for Guest and Reviewer (time-limited roles).")

    def clean(self):
        data = super().clean()
        scope = data.get("scope_type")
        if scope == RoleAssignment.MODULE_RUN:
            if not data.get("module_run"):
                raise ValidationError("Choose the module run.")
            data["scope_id"] = data["module_run"].id
        elif scope != RoleAssignment.UNIVERSITY and not data.get("scope_id"):
            raise ValidationError("Give the scope ID.")
        elif scope == RoleAssignment.UNIVERSITY:
            data["scope_id"] = None
        role = data.get("role")
        if role and role.name in ("Guest", "Reviewer") and not data.get("expires_at"):
            raise ValidationError("Guest and Reviewer roles must have an expiry date.")
        return data


class TAAssignForm(forms.Form):
    user = forms.ModelChoiceField(queryset=User.objects.filter(is_active=True).order_by("username"),
                                  label="Teaching assistant")


class StaffAssignForm(forms.Form):
    """Academic Manager adds a lecturer or module leader to a module run in their scope."""
    user = forms.ModelChoiceField(queryset=User.objects.filter(is_active=True).order_by("username"),
                                  label="Staff member")
    role = forms.ChoiceField(choices=[("Lecturer", "Lecturer"), ("Module Leader", "Module Leader")])


# ---------------------------------------------------------------- academic structure (Registry)

class FacultyForm(forms.ModelForm):
    class Meta:
        model = Faculty
        fields = ["code", "name"]


class DepartmentForm(forms.ModelForm):
    class Meta:
        model = Department
        fields = ["faculty", "code", "name"]


class ProgrammeForm(forms.ModelForm):
    class Meta:
        model = Programme
        fields = ["department", "code", "name"]


class ModuleForm(forms.ModelForm):
    class Meta:
        model = Module
        fields = ["programme", "code", "title", "credits", "level"]


class TermForm(forms.ModelForm):
    class Meta:
        model = Term
        fields = ["name", "start_date", "end_date"]
        widgets = {"start_date": forms.DateInput(attrs={"type": "date"}),
                   "end_date": forms.DateInput(attrs={"type": "date"})}

    def clean(self):
        data = super().clean()
        if data.get("start_date") and data.get("end_date") and data["end_date"] <= data["start_date"]:
            raise ValidationError("The term must end after it starts.")
        return data


class ModuleRunForm(forms.ModelForm):
    class Meta:
        model = ModuleRun
        fields = ["module", "term", "status"]


STRUCTURE_FORMS = {  # whitelist of what Registry may create (anything else -> 404)
    "faculty": ("Faculty", FacultyForm), "department": ("Department", DepartmentForm),
    "programme": ("Programme", ProgrammeForm), "module": ("Module", ModuleForm),
    "term": ("Term", TermForm), "module-run": ("Module run", ModuleRunForm),
}


class EnrolForm(forms.Form):
    student = forms.ModelChoiceField(queryset=User.objects.filter(
        is_active=True, role_assignments__group__name="Student").distinct().order_by("username"))
    module_run = forms.ModelChoiceField(queryset=ModuleRun.objects.select_related("module", "term"))


class HoldForm(forms.ModelForm):
    student = forms.ModelChoiceField(queryset=User.objects.filter(
        is_active=True, role_assignments__group__name="Student").distinct().order_by("username"))

    class Meta:
        model = Hold
        fields = ["student", "type", "reason"]
