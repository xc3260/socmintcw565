from flask import Blueprint, render_template, request, redirect, url_for, flash
from flask_login import login_required, current_user
from models import User, Alert, Case, Investigation, IntelReport, TimelineEntry, db, bcrypt, AuditLog

admin_bp = Blueprint("admin", __name__)

@admin_bp.route("/admin")
@login_required
def admin():
    if current_user.role != "admin":
        return "Access Denied", 403

    users = User.query.all()
    all_cases = Case.query.order_by(Case.created_at.desc()).all()
    all_alerts = Alert.query.order_by(Alert.timestamp.desc()).all()

    # System Metrics & Statistics
    stats = {
        "users_count": User.query.count(),
        "alerts_count": Alert.query.count(),
        "cases_count": Case.query.count(),
        "scans_count": Investigation.query.count(),
        "reports_count": IntelReport.query.count(),
        "timeline_count": TimelineEntry.query.count()
    }

    return render_template(
        "admin.html",
        users=users,
        cases=all_cases,
        alerts=all_alerts,
        stats=stats,
        current_user=current_user
    )

@admin_bp.route("/create-user", methods=["POST"])
@login_required
def create_user():
    if current_user.role != "admin":
        return "Access Denied", 403

    username = request.form["username"]
    password = request.form["password"]
    role = request.form["role"]

    existing = User.query.filter_by(username=username).first()
    if existing:
        flash("Username already exists.", "warning")
        return redirect(url_for("admin.admin"))

    hashed_password = bcrypt.generate_password_hash(password).decode("utf-8")

    user = User(
        username=username,
        password_hash=hashed_password,
        role=role
    )

    db.session.add(user)
    db.session.commit()

    flash(f"Officer account '{username}' created successfully.", "success")
    return redirect(url_for("admin.admin"))

@admin_bp.route("/delete-user/<int:user_id>")
@login_required
def delete_user(user_id):
    if current_user.role != "admin":
        return "Access Denied", 403

    user = db.get_or_404(User, user_id)

    # Prevent deleting yourself
    if user.id == current_user.id:
        flash("You cannot delete your own admin account.", "danger")
        return redirect(url_for("admin.admin"))

    db.session.delete(user)
    db.session.commit()

    flash("User account deleted.", "success")
    return redirect(url_for("admin.admin"))

@admin_bp.route("/admin/audit-logs")
@login_required
def audit_logs():
    if current_user.role != "admin":
        return "Access Denied", 403

    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).all()
    return render_template("audit_logs.html", logs=logs, current_user=current_user)
