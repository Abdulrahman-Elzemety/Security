from django.contrib.auth import views as auth_views
from django.urls import path

from . import views_admin as adm
from . import views_auth as auth
from . import views_teaching as t

urlpatterns = [
    path("", t.dashboard, name="dashboard"),

    # accounts
    path("accounts/login/", auth.LoginView.as_view(), name="login"),
    path("accounts/logout/", auth_views.LogoutView.as_view(), name="logout"),  # POST only (CSRF-protected)
    path("accounts/locked/", auth.lockout, name="lockout"),
    path("accounts/mfa/setup/", auth.mfa_setup, name="mfa_setup"),
    path("accounts/mfa/verify/", auth.mfa_verify, name="mfa_verify"),
    path("accounts/password/", auth.PasswordChangeView.as_view(), name="password_change"),
    path("accounts/password/reset/", auth_views.PasswordResetView.as_view(
        template_name="lms/form.html", email_template_name="lms/password_reset_email.txt",
        extra_context={"title": "Reset password",
                       "intro": "If an account exists for this email, a reset link will be sent."}),
         name="password_reset"),
    path("accounts/password/reset/sent/", auth_views.PasswordResetDoneView.as_view(
        template_name="lms/message.html", extra_context={
            "title": "Check your email",
            "message": "If an account exists for that email, a single-use reset link has been sent."}),
         name="password_reset_done"),
    path("accounts/reset/<uidb64>/<token>/", auth.PasswordResetConfirmView.as_view(),
         name="password_reset_confirm"),
    path("accounts/reset/done/", auth_views.PasswordResetCompleteView.as_view(
        template_name="lms/message.html", extra_context={"title": "Password changed",
                                                         "message": "You can now log in."}),
         name="password_reset_complete"),
    path("profile/", auth.profile, name="profile"),
    path("profile/export/", auth.export_my_data, name="export_my_data"),

    # teaching
    path("modules/<uuid:run_id>/", t.module_detail, name="module"),
    path("modules/<uuid:run_id>/materials/new/", t.material_new, name="material_new"),
    path("materials/<uuid:material_id>/download/", t.material_download, name="material_download"),
    path("materials/<uuid:material_id>/edit/", t.material_edit, name="material_edit"),
    path("materials/<uuid:material_id>/delete/", t.material_delete, name="material_delete"),
    path("modules/<uuid:run_id>/assessments/new/", t.assessment_new, name="assessment_new"),
    path("assessments/<uuid:assessment_id>/", t.assessment_detail, name="assessment"),
    path("assessments/<uuid:assessment_id>/edit/", t.assessment_edit, name="assessment_edit"),
    path("assessments/<uuid:assessment_id>/delete/", t.assessment_delete, name="assessment_delete"),
    path("assessments/<uuid:assessment_id>/submit/", t.submit, name="submit"),
    path("assessments/<uuid:assessment_id>/release/", t.release_grades, name="release_grades"),
    path("submissions/<uuid:submission_id>/download/", t.submission_download, name="submission_download"),
    path("submissions/<uuid:submission_id>/mark/", t.mark, name="mark"),
    path("grades/<uuid:grade_id>/approve/", t.approve_grade, name="approve_grade"),
    path("grades/<uuid:grade_id>/change/", t.change_request_new, name="change_request_new"),
    path("grade-changes/", t.change_requests, name="change_requests"),
    path("grade-changes/<uuid:req_id>/<str:decision>/", t.change_request_decide, name="change_request_decide"),
    path("exams/", t.exams_queue, name="exams"),
    path("modules/<uuid:run_id>/attendance/", t.attendance, name="attendance"),
    path("modules/<uuid:run_id>/announcements/new/", t.announcement_new, name="announcement_new"),
    path("announcements/new/", t.announcement_new, name="announcement_new_university"),
    path("modules/<uuid:run_id>/assign-ta/", t.assign_ta, name="assign_ta"),
    path("modules/<uuid:run_id>/assign-staff/", t.assign_staff, name="assign_staff"),
    path("module-staff/<uuid:ra_id>/remove/", t.staff_remove, name="staff_remove"),
    path("my/grades/", t.my_grades, name="my_grades"),
    path("tutees/", t.tutees, name="tutees"),
    path("reports/", t.reports, name="reports"),

    # administration
    path("admin-users/", adm.users, name="users"),
    path("admin-users/new/", adm.user_new, name="user_new"),
    path("admin-users/<uuid:user_id>/", adm.user_detail, name="user_detail"),
    path("admin-users/<uuid:user_id>/toggle/", adm.user_toggle, name="user_toggle"),
    path("admin-users/<uuid:user_id>/mfa-reset/", adm.mfa_reset, name="mfa_reset"),
    path("roles/assign/", adm.role_assign, name="role_assign"),
    path("roles/<uuid:ra_id>/revoke/", adm.role_revoke, name="role_revoke"),
    path("approvals/", adm.approvals, name="approvals"),
    path("approvals/<uuid:ra_id>/<str:decision>/", adm.approval_decide, name="approval_decide"),
    path("registry/", adm.registry, name="registry"),
    path("registry/students/new/", adm.student_new, name="student_new"),
    path("registry/enrol/", adm.enrol, name="enrol"),
    path("registry/structure/", adm.structure, name="structure"),
    path("registry/structure/new/<slug:kind>/", adm.structure_new, name="structure_new"),
    path("registry/module-runs/<uuid:run_id>/toggle/", adm.run_toggle, name="run_toggle"),
    path("registry/enrolments/<uuid:enrolment_id>/withdraw/", adm.withdraw, name="withdraw"),
    path("holds/", adm.holds, name="holds"),
    path("holds/<uuid:hold_id>/clear/", adm.hold_clear, name="hold_clear"),
    path("audit/", adm.audit_log, name="audit"),
    path("access-review/", adm.access_review, name="access_review"),
]
