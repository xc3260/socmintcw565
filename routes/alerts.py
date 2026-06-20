from flask import Blueprint, render_template, request, redirect, url_for, flash
from flask_login import login_required, current_user
from datetime import datetime
from models import db, Alert, Case, User, TimelineEntry, Investigation, Notification

alerts_bp = Blueprint("alerts", __name__)

@alerts_bp.route("/alerts")
@login_required
def alerts():
    # Filter alerts based on role
    if current_user.role == "admin":
        query = Alert.query
    else:
        query = Alert.query.filter_by(assigned_to=current_user.username)

    # Filtering parameters
    platform = request.args.get("platform")
    severity = request.args.get("severity")
    status = request.args.get("status")

    if platform and platform != "All":
        query = query.filter_by(platform=platform)
    if severity and severity != "All":
        query = query.filter_by(severity=severity)
    if status and status != "All":
        query = query.filter_by(status=status)

    all_alerts = query.order_by(Alert.timestamp.desc()).all()
    officers = User.query.filter_by(role="officer").all()

    # Dynamic metrics
    total_alerts = Alert.query.count()
    open_alerts = Alert.query.filter_by(status="New").count()
    escalated_alerts = Alert.query.filter_by(status="Escalated").count()

    return render_template(
        "alerts.html",
        alerts=all_alerts,
        total_alerts=total_alerts,
        open_alerts=open_alerts,
        escalated_alerts=escalated_alerts,
        officers=officers,
        current_user=current_user
    )

@alerts_bp.route("/alert/create", methods=["POST"])
@login_required
def create_alert():
    platform = request.form.get("platform", "Manual Intake")
    username = request.form.get("username")
    alert_type = request.form.get("alert_type")
    severity = request.form.get("severity", "Medium")
    raw_message = request.form.get("raw_message")

    new_alert = Alert(
        platform=platform,
        username=username,
        alert_type=alert_type,
        severity=severity,
        status="New",
        risk_score=50 if severity == "Medium" else (80 if severity in ["High", "Critical"] else 20),
        explanation=f"Manual threat alert logged by analyst {current_user.username}.",
        raw_message=raw_message
    )
    db.session.add(new_alert)
    db.session.flush()

    # Timeline entry
    timeline = TimelineEntry(
        object_type="alert",
        object_id=new_alert.id,
        activity_type="Alert Created",
        description=f"Manual alert #{new_alert.id} ingested. Source: {platform} Target: {username}.",
        operator=current_user.username
    )
    db.session.add(timeline)
    db.session.commit()

    flash(f"Threat Alert #{new_alert.id} logged successfully.", "success")
    return redirect(url_for("alerts.alerts"))

@alerts_bp.route("/alert/<int:alert_id>")
@login_required
def alert_details(alert_id):
    alert = db.get_or_404(Alert, alert_id)
    
    # Enforce Officer access restrictions
    if current_user.role != "admin" and alert.assigned_to != current_user.username:
        return "Access Denied", 403

    officers = User.query.filter_by(role="officer").all()
    
    # Load timeline entries
    timeline = TimelineEntry.query.filter_by(object_type="alert", object_id=alert_id).order_by(TimelineEntry.timestamp.desc()).all()

    return render_template(
        "alert_details.html",
        alert=alert,
        timeline=timeline,
        officers=officers,
        current_user=current_user
    )

@alerts_bp.route("/alert/<int:alert_id>/edit", methods=["POST"])
@login_required
def edit_alert(alert_id):
    alert = db.get_or_404(Alert, alert_id)
    if current_user.role != "admin" and alert.assigned_to != current_user.username:
        return "Access Denied", 403

    alert.platform = request.form.get("platform")
    alert.username = request.form.get("username")
    alert.alert_type = request.form.get("alert_type")
    alert.severity = request.form.get("severity")
    alert.raw_message = request.form.get("raw_message")

    db.session.flush()

    # Timeline entry
    timeline = TimelineEntry(
        object_type="alert",
        object_id=alert.id,
        activity_type="Alert Updated",
        description=f"Alert specifications revised by {current_user.username}.",
        operator=current_user.username
    )
    db.session.add(timeline)
    db.session.commit()

    flash(f"Alert #{alert_id} updated.", "success")
    return redirect(url_for("alerts.alert_details", alert_id=alert_id))

@alerts_bp.route("/alert/<int:alert_id>/delete", methods=["POST"])
@login_required
def delete_alert(alert_id):
    if current_user.role != "admin":
        return "Access Denied", 403

    alert = db.get_or_404(Alert, alert_id)
    db.session.delete(alert)
    db.session.commit()

    flash(f"Alert #{alert_id} deleted permanently.", "info")
    return redirect(url_for("alerts.alerts"))

@alerts_bp.route("/alert/<int:alert_id>/assign", methods=["POST"])
@login_required
def assign_alert(alert_id):
    if current_user.role != "admin":
        return "Access Denied", 403

    alert = db.get_or_404(Alert, alert_id)
    officer_username = request.form.get("assigned_to")

    old_officer = alert.assigned_to
    alert.assigned_to = officer_username
    alert.status = "Assigned"

    db.session.flush()

    # Timeline entry
    desc = f"Alert assigned to 🕵️ {officer_username}." if not old_officer else f"Alert reassigned from 🕵️ {old_officer} to 🕵️ {officer_username}."
    timeline = TimelineEntry(
        object_type="alert",
        object_id=alert.id,
        activity_type="Alert Assigned",
        description=desc,
        operator=current_user.username
    )
    db.session.add(timeline)
    
    # Generate Local Notification
    if officer_username:
        db.session.add(Notification(
            username=officer_username,
            message=f"Alert #{alert.id} ({alert.platform}) has been assigned to you by Admin {current_user.username}.",
            notification_type="alert_assigned"
        ))

    db.session.commit()

    flash(f"Alert #{alert_id} assigned to {officer_username}.", "success")
    return redirect(url_for("alerts.alert_details", alert_id=alert_id))

@alerts_bp.route("/alert/<int:alert_id>/escalate", methods=["POST"])
@login_required
def escalate_alert(alert_id):
    if current_user.role != "admin":
        return "Access Denied", 403

    alert = db.get_or_404(Alert, alert_id)
    alert.status = "Escalated"
    alert.severity = "Critical"
    alert.risk_score = 99

    db.session.flush()

    # Timeline entry
    timeline = TimelineEntry(
        object_type="alert",
        object_id=alert.id,
        activity_type="Alert Escalated",
        description=f"Alert threat escalated to CRITICAL priority level.",
        operator=current_user.username
    )
    db.session.add(timeline)

    # Generate Local Notifications
    if alert.assigned_to:
        db.session.add(Notification(
            username=alert.assigned_to,
            message=f"Alert #{alert.id} assigned to you has been escalated to CRITICAL severity.",
            notification_type="alert_escalated"
        ))
    
    admins = User.query.filter_by(role="admin").all()
    for admin in admins:
        db.session.add(Notification(
            username=admin.username,
            message=f"Alert #{alert.id} has been escalated to CRITICAL severity level.",
            notification_type="alert_escalated"
        ))

    db.session.commit()

    flash(f"Alert #{alert_id} escalated to Critical.", "danger")
    return redirect(url_for("alerts.alert_details", alert_id=alert_id))

@alerts_bp.route("/alert/<int:alert_id>/close", methods=["POST"])
@login_required
def close_alert(alert_id):
    alert = db.get_or_404(Alert, alert_id)
    if current_user.role != "admin" and alert.assigned_to != current_user.username:
        return "Access Denied", 403

    alert.status = "Closed"
    db.session.flush()

    # Timeline entry
    timeline = TimelineEntry(
        object_type="alert",
        object_id=alert.id,
        activity_type="Alert Closed",
        description=f"Alert marked resolved and closed.",
        operator=current_user.username
    )
    db.session.add(timeline)
    db.session.commit()

    flash(f"Alert #{alert_id} closed.", "success")
    return redirect(url_for("alerts.alert_details", alert_id=alert_id))

@alerts_bp.route("/alert/<int:alert_id>/add-note", methods=["POST"])
@login_required
def add_alert_note(alert_id):
    alert = db.get_or_404(Alert, alert_id)
    if current_user.role != "admin" and alert.assigned_to != current_user.username:
        return "Access Denied", 403

    note_text = request.form.get("note_text")
    if note_text:
        # Save note inside the Timeline Entry as an activity type "Note Added"
        timeline = TimelineEntry(
            object_type="alert",
            object_id=alert.id,
            activity_type="Note Added",
            description=note_text,
            operator=current_user.username
        )
        db.session.add(timeline)
        db.session.commit()
        flash("Analyst note appended to Alert timeline.", "success")
    return redirect(url_for("alerts.alert_details", alert_id=alert_id))

@alerts_bp.route("/alert/<int:alert_id>/start-investigation", methods=["POST"])
@login_required
def start_investigation(alert_id):
    alert = db.get_or_404(Alert, alert_id)
    if current_user.role != "admin" and alert.assigned_to != current_user.username:
        return "Access Denied", 403

    alert.status = "Investigating"
    
    # Initialize an active Investigation
    new_inv = Investigation(
        target=alert.username,
        target_type="Social Media" if "Telegram" in alert.platform or "Twitter" in alert.platform else "Username",
        status="Active",
        priority=alert.severity,
        assigned_officer=current_user.username,
        alert_id=alert.id,
        case_id=alert.case_id,
        results_json=f"[OSINT SCANS STARTED]\nAnalyzing suspect: {alert.username}...\nRetrieving profile telemetry..."
    )
    db.session.add(new_inv)
    db.session.flush()

    # Timeline entry for Alert
    t_alert = TimelineEntry(
        object_type="alert",
        object_id=alert.id,
        activity_type="Investigation Started",
        description=f"OSINT profile lookup session INV-#{new_inv.id} triggered.",
        operator=current_user.username
    )
    # Timeline entry for Investigation
    t_inv = TimelineEntry(
        object_type="investigation",
        object_id=new_inv.id,
        activity_type="Investigation Started",
        description=f"Investigation launched linked to Alert #{alert.id}.",
        operator=current_user.username
    )
    db.session.add_all([t_alert, t_inv])
    db.session.commit()

    flash(f"Investigation INV-#{new_inv.id} initialized.", "success")
    return redirect(url_for("investigation.view_investigation_details", inv_id=new_inv.id))

@alerts_bp.route("/alert/<int:alert_id>/convert-to-case", methods=["POST"])
@login_required
def convert_to_case(alert_id):
    alert = db.get_or_404(Alert, alert_id)
    if current_user.role != "admin" and alert.assigned_to != current_user.username:
        return "Access Denied", 403

    case_title = request.form.get("case_title", f"Case: {alert.alert_type} - {alert.username}")
    description = request.form.get("description", f"Escalated from Alert #{alert.id}.\nRaw payload: {alert.raw_message or 'No message body'}")

    new_case = Case(
        case_title=case_title,
        description=description,
        priority=alert.severity if alert.severity in ["Low", "Medium", "High", "Critical"] else "Medium",
        status="Open",
        assigned_officer=None
    )
    db.session.add(new_case)
    db.session.flush()

    # Update Alert
    alert.case_id = new_case.id
    alert.status = "Converted To Case"

    # Timelines
    t_alert = TimelineEntry(
        object_type="alert",
        object_id=alert.id,
        activity_type="Converted To Case",
        description=f"Incident escalated to Case #{new_case.id}.",
        operator=current_user.username
    )
    t_case = TimelineEntry(
        object_type="case",
        object_id=new_case.id,
        activity_type="Case Created",
        description=f"Case created via escalation conversion of Alert #{alert.id}.",
        operator=current_user.username
    )
    db.session.add_all([t_alert, t_case])
    db.session.commit()

    flash(f"Alert escalated into Case #{new_case.id}.", "success")
    return redirect(url_for("cases.case_details", case_id=new_case.id))
