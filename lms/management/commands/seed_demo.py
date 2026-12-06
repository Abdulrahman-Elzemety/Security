"""Create the 12 roles and demo data for Simpsons University.

    python manage.py seed_demo

Demo accounts all use the password in DEMO_PASSWORD (test data only - never real users).
Staff accounts must set up an authenticator app (TOTP MFA) at first login.
"""
import os
from datetime import date, timedelta

from django.contrib.auth.models import Group
from django.core.management.base import BaseCommand
from django.db import transaction
from django.utils import timezone

from lms.models import (ALL_ROLES, Announcement, Assessment, Department, Enrolment, Faculty, Hold, Module,
                        ModuleRun, Programme, RoleAssignment, Term, User)

RA = RoleAssignment
DEMO_PASSWORD = os.environ.get("DEMO_PASSWORD", "password!123")

# (university ID, first, last, role, scope)   scope: "uni", "run:<code>", "module:<code>", "dept", "tutee:<id>"
ACCOUNTS = [
    ("s1001", "Bart", "Simpson", "Student", "uni"),
    ("s1002", "Lisa", "Simpson", "Student", "uni"),
    ("s1003", "Milhouse", "Van Houten", "Student", "uni"),
    ("g1001", "Gil", "Gunderson", "Guest", "run:KH6000CMD"),
    ("t2001", "Martin", "Prince", "Teaching Assistant", "run:KH6000CMD"),
    ("l2001", "Edna", "Krabappel", "Lecturer", "run:KH6000CMD"),
    ("l2002", "Dewey", "Largo", "Lecturer", "run:KH6001CMD"),
    ("m2001", "Seymour", "Skinner", "Module Leader", "run:KH6000CMD"),
    ("m2002", "Elizabeth", "Hoover", "Module Leader", "run:KH6001CMD"),
    ("a3001", "Gary", "Chalmers", "Academic Manager", "dept"),
    ("r4001", "Patty", "Bouvier", "Registry Officer", "uni"),
    ("e4002", "Selma", "Bouvier", "Exams Officer", "uni"),
    ("ss4003", "Helen", "Lovejoy", "Student Services Officer", "uni"),
    ("v5001", "John", "Frink", "Reviewer", "module:KH6000CMD"),
    ("it6001", "Carl", "Carlson", "IT Administrator", "uni"),
    ("sec6002", "Lenny", "Leonard", "Security Officer", "uni"),
]


class Command(BaseCommand):
    help = "Create roles and demo data (idempotent)."

    @transaction.atomic
    def handle(self, *args, **opts):
        groups = {r: Group.objects.get_or_create(name=r)[0] for r in ALL_ROLES}

        fac, _ = Faculty.objects.get_or_create(code="FCI", defaults={"name": "Faculty of Computing and Informatics"})
        dept, _ = Department.objects.get_or_create(code="CS", defaults={"faculty": fac, "name": "Computer Science"})
        prog, _ = Programme.objects.get_or_create(code="BSC-CS", defaults={"department": dept,
                                                                         "name": "BSc Computer Science"})
        term, _ = Term.objects.get_or_create(name="2026/27 Semester 1",
                                             defaults={"start_date": date(2026, 9, 28), "end_date": date(2027, 1, 22)})
        runs, modules = {}, {}
        for code, title in [("KH6000CMD", "Security"), ("KH6001CMD", "Machine Learning")]:
            m, _ = Module.objects.get_or_create(code=code, defaults={"programme": prog, "title": title,
                                                                     "credits": 20, "level": 6})
            modules[code] = m
            runs[code], _ = ModuleRun.objects.get_or_create(module=m, term=term)

        users = {}
        for uid, first, last, role, scope in ACCOUNTS:
            u, created = User.objects.get_or_create(username=uid, defaults={
                "first_name": first, "last_name": last, "email": f"{uid}@simpsons.example"})
            if created:
                u.set_password(DEMO_PASSWORD)
                u.save()
            users[uid] = u
            scope_type, scope_id, expires = RA.UNIVERSITY, None, None
            if scope.startswith("run:"):
                scope_type, scope_id = RA.MODULE_RUN, runs[scope[4:]].id
            elif scope.startswith("module:"):
                scope_type, scope_id = RA.MODULE, modules[scope[7:]].id
            elif scope == "dept":
                scope_type, scope_id = RA.DEPARTMENT, dept.id
            if role in ("Guest", "Reviewer"):  # time-limited roles
                expires = timezone.now() + timedelta(days=90)
            RA.objects.get_or_create(user=u, group=groups[role], scope_type=scope_type, scope_id=scope_id,
                                     defaults={"expires_at": expires})

        # Edna Krabappel is also Bart's personal tutor (tutee scope).
        RA.objects.get_or_create(user=users["l2001"], group=groups["Lecturer"], scope_type=RA.TUTEE,
                                 scope_id=users["s1001"].id)

        for sid in ("s1001", "s1002", "s1003"):
            for run in runs.values():
                Enrolment.objects.get_or_create(student=users[sid], module_run=run)

        Assessment.objects.get_or_create(module_run=runs["KH6000CMD"], title="Coursework 1: Security report",
                                         defaults={"brief": "Upload your report as PDF or DOCX.", "weight": 100,
                                                   "max_mark": 100, "due_at": timezone.now() + timedelta(days=12)})
        Announcement.objects.get_or_create(module_run=runs["KH6000CMD"], title="Welcome to KH6000CMD",
                                           defaults={"body": "Lab sessions start this week.",
                                                     "author": users["l2001"]})
        Hold.objects.get_or_create(student=users["s1003"], type="financial", cleared_at=None,
                                   defaults={"reason": "Unpaid tuition fees (demo)", "placed_by": users["ss4003"]})

        self.stdout.write(self.style.SUCCESS(
            f"Demo data ready: {len(ACCOUNTS)} accounts, 12 roles. Demo password: {DEMO_PASSWORD}"))
