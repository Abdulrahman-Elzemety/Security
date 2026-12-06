"""Security tests: each test proves one control from Milestone 1 / the risk register works.

Run:  python manage.py test lms
"""
import shutil
import tempfile

from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.db import IntegrityError, transaction
from django.test import TestCase, override_settings
from django.urls import reverse
from django_otp import DEVICE_ID_SESSION_KEY
from django_otp.plugins.otp_totp.models import TOTPDevice

from .management.commands.seed_demo import DEMO_PASSWORD
from .models import (Announcement, Assessment, AuditLog, Grade, GradeChangeRequest, ModuleRun, RoleAssignment,
                     Submission, User)

TMP_MEDIA = tempfile.mkdtemp()
PDF = b"%PDF-1.4\n% test file\n"


@override_settings(MEDIA_ROOT=TMP_MEDIA, SECURE_SSL_REDIRECT=False, SESSION_COOKIE_SECURE=False,
                   CSRF_COOKIE_SECURE=False)
class SecurityTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_demo", verbosity=0)
        cls.sec_run = ModuleRun.objects.get(module__code="KH6000CMD")
        cls.ml_run = ModuleRun.objects.get(module__code="KH6001CMD")
        cls.assessment = Assessment.objects.get(module_run=cls.sec_run)

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        shutil.rmtree(TMP_MEDIA, ignore_errors=True)

    # ---------------------------------------------------------------- helpers
    def login(self, uid, mfa=True):
        """Log in; staff also get a verified TOTP device in the session (as after entering a code)."""
        user = User.objects.get(username=uid)
        self.client.force_login(user)
        if mfa:
            device, _ = TOTPDevice.objects.get_or_create(user=user, name="test", defaults={"confirmed": True})
            session = self.client.session
            session[DEVICE_ID_SESSION_KEY] = device.persistent_id
            session.save()
        return user

    def submit_pdf(self, uid="s1001", name="report.pdf", content=PDF):
        self.login(uid, mfa=False)
        return self.client.post(reverse("submit", args=[self.assessment.id]),
                                {"file": SimpleUploadedFile(name, content, content_type="application/pdf")})

    def make_grade(self, status=Grade.DRAFT, marker="l2001"):
        self.submit_pdf()
        sub = Submission.objects.filter(student__username="s1001").order_by("-attempt_no").first()
        return Grade.objects.create(submission=sub, mark=55, status=status,
                                    graded_by=User.objects.get(username=marker))

    # ---------------------------------------------------------------- A01 broken access control
    def test_anonymous_users_are_sent_to_login(self):
        r = self.client.get(reverse("dashboard"))
        self.assertRedirects(r, reverse("login") + "?next=/", fetch_redirect_response=False)

    def test_student_cannot_download_another_students_submission_idor(self):
        self.submit_pdf("s1001")
        sub = Submission.objects.get(student__username="s1001")
        self.login("s1002", mfa=False)
        r = self.client.get(reverse("submission_download", args=[sub.id]))
        self.assertEqual(r.status_code, 403)
        self.assertTrue(AuditLog.objects.filter(action="access.denied", actor__username="s1002").exists())

    def test_owner_can_download_own_submission(self):
        self.submit_pdf("s1001")
        sub = Submission.objects.get(student__username="s1001")
        r = self.client.get(reverse("submission_download", args=[sub.id]))
        self.assertEqual(r.status_code, 200)
        self.assertIn("attachment", r["Content-Disposition"])

    def test_lecturer_cannot_see_marks_outside_their_scope(self):
        self.login("l2002")  # Machine Learning lecturer
        r = self.client.get(reverse("assessment", args=[self.assessment.id]))  # Security assessment
        self.assertEqual(r.status_code, 403)

    def test_it_admin_cannot_see_grades(self):
        self.login("it6001")
        self.assertEqual(self.client.get(reverse("assessment", args=[self.assessment.id])).status_code, 403)

    def test_only_security_officer_reads_audit_log_and_access_review(self):
        self.login("it6001")
        self.assertEqual(self.client.get(reverse("audit")).status_code, 403)
        self.assertEqual(self.client.get(reverse("access_review")).status_code, 403)
        User.objects.filter(username="l2002").update(is_active=False)  # left the university, role still active
        self.login("sec6002")
        self.assertEqual(self.client.get(reverse("audit")).status_code, 200)
        page = self.client.get(reverse("access_review")).content.decode()
        self.assertIn("account disabled", page)          # leaver whose role was never revoked
        self.assertIn("staff role without MFA set up", page)  # e.g. m2002 has never enrolled an authenticator
        self.assertTrue(AuditLog.objects.filter(action="access_review.view", actor__username="sec6002").exists())

    def test_guest_reads_materials_but_not_assessments(self):
        self.login("g1001", mfa=False)
        self.assertEqual(self.client.get(reverse("module", args=[self.sec_run.id])).status_code, 200)
        self.assertEqual(self.client.get(reverse("assessment", args=[self.assessment.id])).status_code, 403)

    def test_expired_role_gives_no_access(self):
        RoleAssignment.objects.filter(user__username="g1001").update(expires_at="2020-01-01T00:00Z")
        self.login("g1001", mfa=False)
        self.assertEqual(self.client.get(reverse("module", args=[self.sec_run.id])).status_code, 403)

    # ---------------------------------------------------------------- A07 authentication
    def test_staff_must_complete_mfa(self):
        self.login("l2001", mfa=False)
        r = self.client.get(reverse("dashboard"))
        self.assertRedirects(r, reverse("mfa_verify"), fetch_redirect_response=False)

    def test_account_locks_after_five_failed_logins(self):
        url = reverse("login")
        for _ in range(5):
            self.client.post(url, {"username": "s1002", "password": DEMO_PASSWORD + "-wrong"})
        r = self.client.post(url, {"username": "s1002", "password": DEMO_PASSWORD})
        self.assertEqual(r.status_code, 429)  # locked, even with the right password
        self.assertTrue(AuditLog.objects.filter(action="login.failed").count() >= 5)

    def test_passwords_stored_as_argon2_hashes(self):
        self.assertTrue(User.objects.get(username="s1001").password.startswith("argon2$argon2id$"))

    # ---------------------------------------------------------------- separation of duties (grades)
    def test_marker_cannot_approve_own_mark(self):
        g = self.make_grade(marker="m2001")
        self.login("m2001")
        self.client.post(reverse("approve_grade", args=[g.id]))
        g.refresh_from_db()
        self.assertEqual(g.status, Grade.DRAFT)

    def test_database_blocks_self_approval(self):
        g = self.make_grade()
        g.approved_by = g.graded_by
        with self.assertRaises(IntegrityError), transaction.atomic():
            g.save()

    def test_module_leader_approves_and_only_exams_officer_releases(self):
        g = self.make_grade()
        self.login("m2001")
        self.client.post(reverse("approve_grade", args=[g.id]))
        self.client.post(reverse("release_grades", args=[self.assessment.id]))  # not allowed for ML
        g.refresh_from_db()
        self.assertEqual(g.status, Grade.APPROVED)
        self.login("e4002")
        self.client.post(reverse("release_grades", args=[self.assessment.id]))
        g.refresh_from_db()
        self.assertEqual(g.status, Grade.RELEASED)
        self.assertEqual(g.history.count(), 2)

    def test_released_grade_change_needs_three_people(self):
        g = self.make_grade(status=Grade.RELEASED)
        self.login("m2001")
        self.client.post(reverse("change_request_new", args=[g.id]), {"new_mark": 70, "reason": "re-mark"})
        req = GradeChangeRequest.objects.get(grade=g)
        self.login("e4002")  # Exams cannot apply before an Academic Manager approves
        self.assertEqual(self.client.post(reverse("change_request_decide", args=[req.id, "apply"])).status_code, 403)
        self.login("a3001")
        self.client.post(reverse("change_request_decide", args=[req.id, "approve"]))
        self.login("e4002")
        self.client.post(reverse("change_request_decide", args=[req.id, "apply"]))
        g.refresh_from_db()
        self.assertEqual(g.mark, 70)
        self.assertTrue(AuditLog.objects.filter(action="grade_change.apply").exists())

    # ---------------------------------------------------------------- role administration
    def test_it_admin_cannot_assign_role_to_self_and_staff_roles_need_approval(self):
        admin = self.login("it6001")
        lecturer = User.objects.get(username="l2002")
        from django.contrib.auth.models import Group
        role = Group.objects.get(name="Lecturer")
        self.client.post(reverse("role_assign"), {"user": admin.id, "role": role.id, "scope_type": "university"})
        self.assertFalse(RoleAssignment.objects.filter(user=admin, group=role).exists())
        self.client.post(reverse("role_assign"), {"user": lecturer.id, "role": role.id,
                                                  "scope_type": "module_run", "module_run": self.sec_run.id})
        ra = RoleAssignment.objects.get(user=lecturer, group=role, scope_id=self.sec_run.id)
        self.assertEqual(ra.status, RoleAssignment.PENDING)  # not active until approved
        self.login("a3001")  # Academic Manager for the department that owns this module
        self.client.post(reverse("approval_decide", args=[ra.id, "approve"]))
        ra.refresh_from_db()
        self.assertEqual(ra.status, RoleAssignment.ACTIVE)
        self.assertNotEqual(ra.approved_by_id, ra.granted_by_id)

    def test_any_academic_manager_approves_staff_roles_of_any_scope(self):
        from django.contrib.auth.models import Group
        it, lecturer = User.objects.get(username="it6001"), User.objects.get(username="l2002")
        role = Group.objects.get(name="Module Leader")
        uni = RoleAssignment.objects.create(user=lecturer, group=role, scope_type="university", granted_by=it,
                                            status=RoleAssignment.PENDING)
        self.login("a3001")  # department-level Academic Manager still sees and approves it
        self.assertIn(reverse("approval_decide", args=[uni.id, "approve"]),
                      self.client.get(reverse("approvals")).content.decode())
        self.client.post(reverse("approval_decide", args=[uni.id, "approve"]))
        uni.refresh_from_db()
        self.assertEqual(uni.status, RoleAssignment.ACTIVE)
        self.login("m2001")  # other staff cannot approve roles at all
        own = RoleAssignment.objects.create(user=lecturer, group=role, scope_type="university", granted_by=it,
                                            status=RoleAssignment.PENDING)
        self.assertEqual(self.client.post(reverse("approval_decide", args=[own.id, "approve"])).status_code, 403)

    # ---------------------------------------------------------------- file upload
    def test_executable_upload_rejected(self):
        self.submit_pdf(name="virus.exe", content=b"MZ\x90\x00")
        self.assertFalse(Submission.objects.exists())

    def test_fake_pdf_rejected(self):
        self.submit_pdf(name="report.pdf", content=b"<script>alert(1)</script>")
        self.assertFalse(Submission.objects.exists())

    def test_valid_pdf_accepted_with_hash_and_random_name(self):
        self.submit_pdf()
        s = Submission.objects.get()
        self.assertEqual(len(s.sha256), 64)
        self.assertNotIn("report", s.file.name)  # stored under a random name

    # ---------------------------------------------------------------- holds, XSS, headers, audit
    def test_hold_withholds_grades(self):
        self.login("s1003", mfa=False)  # has a financial hold in the demo data
        r = self.client.get(reverse("my_grades"))
        self.assertContains(r, "withheld")

    def test_announcement_script_is_escaped(self):
        Announcement.objects.create(module_run=self.sec_run, title="x", body="<script>alert(1)</script>",
                                    author=User.objects.get(username="l2001"))
        self.login("s1001", mfa=False)
        r = self.client.get(reverse("module", args=[self.sec_run.id]))
        self.assertNotContains(r, "<script>alert(1)</script>")
        self.assertContains(r, "&lt;script&gt;")

    def test_security_headers_present(self):
        r = self.client.get(reverse("login"))
        self.assertIn("default-src 'self'", r["Content-Security-Policy"])
        self.assertEqual(r["X-Frame-Options"], "DENY")
        self.assertEqual(r["X-Content-Type-Options"], "nosniff")

    def test_every_page_renders_for_its_role(self):
        """Smoke test: each role can open each of its pages (catches broken templates)."""
        self.submit_pdf()
        sub = Submission.objects.get()
        g = Grade.objects.create(submission=sub, mark=60, graded_by=User.objects.get(username="l2001"))
        run, a = self.sec_run.id, self.assessment.id
        pages = {
            "s1001": ["dashboard", "my_grades", "profile", ("module", run), ("assessment", a)],
            "g1001": ["dashboard", ("module", run)],
            "t2001": [("module", run), ("material_new", run), ("attendance", run), ("mark", sub.id)],
            "l2001": [("assessment_new", run), ("announcement_new", run), ("assessment", a), "tutees",
                      "password_change", ("assessment_edit", a)],
            "m2001": [("assign_ta", run), "change_requests"],
            "a3001": ["reports", "approvals", "change_requests", ("assign_staff", run)],
            "r4001": ["registry", "student_new", "enrol", "structure", ("structure_new", "module")],
            "e4002": ["exams", ("assessment", a)],
            "ss4003": ["holds"],
            "v5001": [("module", run), ("assessment", a)],
            "it6001": ["users", "user_new", "role_assign", ("user_detail", sub.student_id)],
            "sec6002": ["audit", "access_review"],
        }
        for uid, names in pages.items():
            self.login(uid, mfa=uid not in ("s1001", "g1001"))  # students/guests have no MFA requirement
            for p in names:
                name, args = (p if isinstance(p, tuple) else (p, None))
                url = reverse(name, args=[args] if args else None)
                self.assertEqual(self.client.get(url).status_code, 200, f"{uid} {url}")
        self.client.logout()
        self.assertEqual(self.client.get(reverse("login")).status_code, 200)
        self.assertEqual(self.client.get(reverse("password_reset")).status_code, 200)

    def test_permission_matrix_matches_milestone_1(self):
        """Every action in the Milestone 1 permission matrix (4.3), tried by one account of each of the 12 roles:
        the roles in the matrix must get in, everyone else must get 403."""
        u = {n: User.objects.get(username=n) for n in ("s1001", "s1002", "t2001", "l2001", "m2001", "a3001")}
        self.submit_pdf("s1001")
        self.submit_pdf("s1002")
        sub1, sub2 = (Submission.objects.get(student=u[s]) for s in ("s1001", "s1002"))
        released = Grade.objects.create(submission=sub1, mark=60, status=Grade.RELEASED, graded_by=u["t2001"],
                                        approved_by=u["m2001"])
        draft = Grade.objects.create(submission=sub2, mark=50, graded_by=u["l2001"])
        to_decide = GradeChangeRequest.objects.create(grade=released, new_mark=65, reason="re-mark",
                                                      requested_by=u["m2001"])
        to_apply = GradeChangeRequest.objects.create(grade=released, new_mark=66, reason="re-mark",
                                                     requested_by=u["m2001"], approved_by=u["a3001"],
                                                     status=GradeChangeRequest.APPROVED)
        run, a = self.sec_run.id, self.assessment.id
        pdf = lambda: {"file": SimpleUploadedFile("r.pdf", PDF, content_type="application/pdf")}  # noqa: E731
        teach = {"t2001", "l2001", "m2001"}
        matrix = [  # (action, method, url name, url arg, POST data, roles allowed)
            ("view course materials", "get", "module", run, None, teach | {"s1001", "g1001", "a3001", "v5001"}),
            ("upload / edit materials", "get", "material_new", run, None, teach),
            ("submit assessment", "post", "submit", a, pdf, {"s1001"}),
            ("enter draft marks", "get", "mark", sub2.id, None, teach),
            ("approve marks", "post", "approve_grade", draft.id, {}, {"m2001"}),
            ("release grades", "post", "release_grades", a, {}, {"e4002"}),
            ("request released-grade change", "get", "change_request_new", released.id, None, {"m2001"}),
            ("approve released-grade change", "post", "change_request_decide", (to_decide.id, "approve"), {},
             {"a3001"}),
            ("apply released-grade change", "post", "change_request_decide", (to_apply.id, "apply"), {}, {"e4002"}),
            ("view grades", "get", "assessment", a, None, teach | {"s1001", "a3001", "e4002", "v5001"}),
            ("view own grades", "get", "my_grades", None, None, {"s1001"}),
            ("manage enrolments", "get", "enrol", None, None, {"r4001"}),
            ("academic structure", "get", "structure", None, None, {"r4001"}),
            ("create student accounts", "get", "student_new", None, None, {"r4001"}),
            ("create staff accounts", "get", "user_new", None, None, {"it6001"}),
            ("assign roles", "get", "role_assign", None, None, {"it6001"}),
            ("assign TAs", "get", "assign_ta", run, None, {"m2001"}),
            ("assign lecturers / module leaders", "get", "assign_staff", run, None, {"a3001"}),
            ("approve staff roles", "get", "approvals", None, None, {"a3001"}),
            ("reports", "get", "reports", None, None, {"a3001"}),
            ("record attendance", "get", "attendance", run, None, teach),
            ("post module announcement", "get", "announcement_new", run, None, {"l2001", "m2001", "a3001"}),
            ("personal tutees", "get", "tutees", None, None, {"l2001"}),
            ("release queue", "get", "exams", None, None, {"e4002"}),
            ("place / clear holds", "get", "holds", None, None, {"ss4003"}),
            ("view audit log", "get", "audit", None, None, {"sec6002"}),
            ("access review", "get", "access_review", None, None, {"sec6002"}),
        ]
        accounts = ["s1001", "g1001", "t2001", "l2001", "m2001", "a3001", "r4001", "e4002", "ss4003", "v5001",
                    "it6001", "sec6002"]  # one account per role, 12 roles
        wrong = []
        for action, method, name, arg, data, allowed in matrix:
            args = list(arg) if isinstance(arg, tuple) else ([arg] if arg else None)
            for uid in accounts:
                self.login(uid, mfa=uid not in ("s1001", "g1001"))
                body = data() if callable(data) else data
                r = getattr(self.client, method)(reverse(name, args=args), body) if method == "post" \
                    else self.client.get(reverse(name, args=args))
                if (r.status_code != 403) != (uid in allowed):
                    wrong.append(f"{action}: {uid} got {r.status_code}")
        self.assertEqual(wrong, [])

    # ---------------------------------------------------------------- staff assignment, structure, edit/delete
    def test_academic_manager_assigns_and_removes_staff(self):
        self.login("l2002")  # Machine Learning lecturer: no access to Security marks yet
        self.assertEqual(self.client.get(reverse("assessment", args=[self.assessment.id])).status_code, 403)
        self.login("a3001")
        self.client.post(reverse("assign_staff", args=[self.sec_run.id]),
                         {"user": User.objects.get(username="l2002").id, "role": "Lecturer"})
        ra = RoleAssignment.objects.get(user__username="l2002", scope_id=self.sec_run.id)
        self.assertEqual(ra.status, RoleAssignment.ACTIVE)
        self.login("l2002")
        self.assertEqual(self.client.get(reverse("assessment", args=[self.assessment.id])).status_code, 200)
        self.login("a3001")
        self.client.post(reverse("staff_remove", args=[ra.id]))
        self.login("l2002")
        self.assertEqual(self.client.get(reverse("assessment", args=[self.assessment.id])).status_code, 403)

    def test_only_academic_manager_assigns_staff(self):
        self.login("l2001")
        self.assertEqual(self.client.get(reverse("assign_staff", args=[self.sec_run.id])).status_code, 403)

    def test_module_leader_can_remove_tas_but_not_lecturers(self):
        lecturer = RoleAssignment.objects.get(user__username="l2001", scope_id=self.sec_run.id)
        ta = RoleAssignment.objects.get(user__username="t2001", scope_id=self.sec_run.id)
        self.login("m2001")
        self.assertEqual(self.client.post(reverse("staff_remove", args=[lecturer.id])).status_code, 403)
        self.client.post(reverse("staff_remove", args=[ta.id]))
        ta.refresh_from_db()
        self.assertEqual(ta.status, RoleAssignment.REVOKED)

    def test_registry_manages_structure_and_others_cannot(self):
        from .models import Module, Term
        self.login("r4001")
        self.client.post(reverse("structure_new", args=["term"]),
                         {"name": "2026/27 Semester 2", "start_date": "2027-02-01", "end_date": "2027-06-11"})
        term = Term.objects.get(name="2026/27 Semester 2")
        self.client.post(reverse("structure_new", args=["module-run"]),
                         {"module": Module.objects.get(code="KH6000CMD").id, "term": term.id, "status": "open"})
        self.assertTrue(ModuleRun.objects.filter(term=term).exists())
        self.assertEqual(self.client.get(reverse("structure_new", args=["user"])).status_code, 404)  # not whitelisted
        self.client.post(reverse("structure_new", args=["term"]),  # end before start is rejected
                         {"name": "Bad term", "start_date": "2027-06-01", "end_date": "2027-01-01"})
        self.assertFalse(Term.objects.filter(name="Bad term").exists())
        self.login("s1001", mfa=False)
        self.assertEqual(self.client.get(reverse("structure")).status_code, 403)

    def test_material_edit_and_delete_need_teaching_role(self):
        from .models import Material
        m = Material.objects.create(module_run=self.sec_run, title="Week 1 slides", url="https://example.com/w1",
                                    created_by=User.objects.get(username="t2001"))
        self.login("s1001", mfa=False)
        self.assertEqual(self.client.post(reverse("material_delete", args=[m.id])).status_code, 403)
        self.login("t2001")
        self.client.post(reverse("material_edit", args=[m.id]),
                         {"title": "Week 1 slides (v2)", "url": "https://example.com/w1",
                          "visible_from": "2026-12-01T09:00"})
        m.refresh_from_db()
        self.assertEqual(m.title, "Week 1 slides (v2)")
        self.client.post(reverse("material_delete", args=[m.id]))
        self.assertFalse(Material.objects.filter(pk=m.pk).exists())

    def test_closed_module_run_refuses_submissions(self):
        ModuleRun.objects.filter(pk=self.sec_run.pk).update(status="closed")
        self.submit_pdf()
        self.assertFalse(Submission.objects.exists())

    def test_assessment_with_submissions_cannot_be_deleted(self):
        self.submit_pdf()
        self.login("l2001")
        self.client.post(reverse("assessment_delete", args=[self.assessment.id]))
        self.assertTrue(Assessment.objects.filter(pk=self.assessment.pk).exists())

    def test_logged_in_pages_are_not_cached(self):
        self.login("s1001", mfa=False)
        cc = self.client.get(reverse("my_grades"))["Cache-Control"]
        self.assertIn("no-store", cc)
        self.assertIn("private", cc)

    def test_audit_log_is_append_only(self):
        entry = AuditLog.objects.create(action="test", outcome="success")
        entry.action = "changed"
        with self.assertRaises(PermissionError):
            entry.save()
        with self.assertRaises(PermissionError):
            entry.delete()

    def test_password_and_mfa_resets_are_audited_and_user_alerted(self):
        from django.contrib.auth.tokens import default_token_generator
        from django.core import mail
        from django.utils.encoding import force_bytes
        from django.utils.http import urlsafe_base64_encode
        user = User.objects.get(username="s1002")
        uid = urlsafe_base64_encode(force_bytes(user.pk))
        link = self.client.get(reverse("password_reset_confirm", args=[uid, default_token_generator.make_token(user)]))
        self.client.post(link["Location"], {"new_password1": DEMO_PASSWORD + "-renewed",
                                            "new_password2": DEMO_PASSWORD + "-renewed"})
        self.assertTrue(AuditLog.objects.filter(action="password.reset", actor=user).exists())
        self.assertTrue(any("password was reset" in m.subject for m in mail.outbox))
        lecturer = User.objects.get(username="l2001")
        TOTPDevice.objects.create(user=lecturer, name="phone", confirmed=True)
        self.login("it6001")
        self.client.post(reverse("mfa_reset", args=[lecturer.id]))
        self.assertFalse(TOTPDevice.objects.filter(user=lecturer, name="phone").exists())
        self.assertTrue(any("MFA was reset" in m.subject and m.to == [lecturer.email] for m in mail.outbox))

    def test_each_person_only_sees_their_own_buttons(self):
        """The page only offers the actions the server will allow (the server still checks every request)."""
        own = self.make_grade(marker="m2001")
        self.login("m2001")
        page = self.client.get(reverse("assessment", args=[self.assessment.id])).content.decode()
        self.assertNotIn(reverse("approve_grade", args=[own.id]), page)       # cannot approve own mark
        g = self.make_grade(status=Grade.RELEASED)
        req = GradeChangeRequest.objects.create(grade=g, new_mark=70, reason="re-mark",
                                                requested_by=User.objects.get(username="m2001"))
        approve, apply = (reverse("change_request_decide", args=[req.id, d]) for d in ("approve", "apply"))
        self.login("e4002")                                                      # Exams Officer: no Approve
        self.assertNotIn(approve, self.client.get(reverse("change_requests")).content.decode())
        self.login("a3001")                                                      # Academic Manager: Approve
        self.assertIn(approve, self.client.get(reverse("change_requests")).content.decode())
        self.client.post(approve)
        self.assertNotIn(apply, self.client.get(reverse("change_requests")).content.decode())
        self.login("e4002")                                                      # Exams Officer: Apply
        self.assertIn(apply, self.client.get(reverse("change_requests")).content.decode())

    # ---------------------------------------------------------------- whole-site check of links and buttons
    def test_no_page_offers_a_link_or_button_the_user_cannot_use(self):
        """Every demo user opens every page they can reach; every link shown must open, and every button
        shown must not be refused. Catches any action offered to someone the server will block."""
        import re
        from datetime import date
        from .models import Attendance, Material
        from django.contrib.auth.models import Group
        u = {x.username: x for x in User.objects.all()}
        # data so that every kind of row and button appears somewhere
        draft = self.make_grade()                                             # s1001, marked by l2001
        self.submit_pdf("s1002")
        sub2 = Submission.objects.filter(student__username="s1002").order_by("-attempt_no").first()
        Grade.objects.create(submission=sub2, mark=50, status=Grade.DRAFT, graded_by=u["m2001"])  # ML's own mark
        released = self.make_grade(status=Grade.RELEASED)
        GradeChangeRequest.objects.create(grade=released, new_mark=60, reason="re-mark", requested_by=u["m2001"])
        GradeChangeRequest.objects.create(grade=released, new_mark=61, reason="typo", requested_by=u["m2001"],
                                          status=GradeChangeRequest.APPROVED, approved_by=u["a3001"])
        Material.objects.create(module_run=self.sec_run, title="Week 1 slides", url="https://example.org",
                                created_by=u["l2001"])
        Attendance.objects.create(module_run=self.sec_run, student=u["s1001"], session_date=date(2026, 10, 1),
                                  status="present", recorded_by=u["l2001"])
        RoleAssignment.objects.create(user=u["l2002"], group=Group.objects.get(name="Teaching Assistant"),
                                      scope_type=RoleAssignment.MODULE_RUN, scope_id=self.sec_run.id,
                                      status=RoleAssignment.PENDING, granted_by=u["it6001"])
        User.objects.create_superuser("admin0", "admin0@simpsons.example", "break-glass-" + DEMO_PASSWORD)
        u = {x.username: x for x in User.objects.all()}
        skip = ("/accounts/logout/", "/static/", "/accounts/password/reset")
        problems, pages_opened, buttons_tried = [], 0, 0
        for uid in sorted(u):
            self.client.logout()
            self.login(uid, mfa=uid[0] not in "sg")
            seen, queue, buttons = set(), ["/"], set()
            while queue and len(seen) < 150:
                page = queue.pop(0)
                if page in seen:
                    continue
                seen.add(page)
                pages_opened += 1
                r = self.client.get(page)
                if r.status_code in (403, 404):
                    problems.append(f"{uid}: link to {page} gives {r.status_code}")
                    continue
                if "text/html" not in r.get("Content-Type", ""):
                    continue
                html = r.content.decode()
                for link in re.findall(r'href="(/[^"#?]*)', html):
                    if not link.startswith(skip) and link not in seen:
                        queue.append(link)
                for action in re.findall(r'<form method="post" action="(/[^"]+)"', html):
                    if not action.startswith(skip):
                        buttons.add((page, action))
            for page, action in sorted(buttons):
                buttons_tried += 1
                with transaction.atomic():
                    code = self.client.post(action, {}).status_code
                    transaction.set_rollback(True)
                if code in (403, 404):
                    problems.append(f"{uid}: button on {page} -> POST {action} gives {code}")
        print(f"\n[site check] {len(u)} users, {pages_opened} pages opened, {buttons_tried} buttons tried")
        self.assertGreater(pages_opened, 150)   # the crawl really covers the site
        self.assertGreater(buttons_tried, 30)
        self.assertEqual(problems, [], "\n" + "\n".join(problems))
