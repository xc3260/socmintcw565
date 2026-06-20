from flask import Blueprint, render_template, request, redirect, url_for, flash
from flask_login import login_required, current_user
from datetime import datetime
from models import db, IntelReport, Case, Alert, Investigation, TimelineEntry, Notification

reports_bp = Blueprint("reports", __name__)

@reports_bp.route("/reports")
@login_required
def reports():
    # Officers only view their own drafts/reports or submitted reports. Admins view all.
    if current_user.role == "admin":
        all_reports = IntelReport.query.order_by(IntelReport.created_at.desc()).all()
    else:
        all_reports = IntelReport.query.filter(
            (IntelReport.created_by == current_user.username) | 
            (IntelReport.status.in_(["Submitted", "Approved"]))
        ).order_by(IntelReport.created_at.desc()).all()

    # Dropdowns linking sources
    cases = Case.query.all()
    alerts = Alert.query.all()
    investigations = Investigation.query.all()

    selected_case_id = request.args.get("case_id", type=int)
    selected_alert_id = request.args.get("alert_id", type=int)
    selected_investigation_id = request.args.get("investigation_id", type=int)

    return render_template(
        "reports.html",
        reports=all_reports,
        cases=cases,
        alerts=alerts,
        investigations=investigations,
        selected_case_id=selected_case_id,
        selected_alert_id=selected_alert_id,
        selected_investigation_id=selected_investigation_id,
        current_user=current_user
    )

@reports_bp.route("/report/create", methods=["POST"])
@login_required
def create_report():
    title = request.form.get("title")
    report_type = request.form.get("report_type", "Case Briefing")
    case_id = request.form.get("case_id")
    alert_id = request.form.get("alert_id")
    investigation_id = request.form.get("investigation_id")

    exec_summary = request.form.get("executive_summary", "")
    findings = request.form.get("findings", "")
    risk_assessment = request.form.get("risk_assessment", "")
    recommendations = request.form.get("recommendations", "")
    analyst_notes = request.form.get("analyst_notes", "")

    # Clean ForeignKey mappings
    c_val = int(case_id) if case_id else None
    a_val = int(alert_id) if alert_id else None
    i_val = int(investigation_id) if investigation_id else None

    # Check permission if linking case, alert, or investigation
    if current_user.role != "admin":
        if c_val:
            case_obj = db.session.get(Case, c_val)
            if not case_obj or case_obj.assigned_officer != current_user.username:
                flash("Access Denied: You cannot link this report to a case assigned to someone else.", "danger")
                return redirect(url_for("reports.reports"))
        if a_val:
            alert_obj = db.session.get(Alert, a_val)
            if not alert_obj or alert_obj.assigned_to != current_user.username:
                flash("Access Denied: You cannot link this report to an alert assigned to someone else.", "danger")
                return redirect(url_for("reports.reports"))
        if i_val:
            inv_obj = db.session.get(Investigation, i_val)
            if not inv_obj or inv_obj.assigned_officer != current_user.username:
                flash("Access Denied: You cannot link this report to an investigation assigned to someone else.", "danger")
                return redirect(url_for("reports.reports"))

    new_report = IntelReport(
        report_title=title,
        report_type=report_type,
        status="Draft",
        case_id=c_val,
        alert_id=a_val,
        investigation_id=i_val,
        executive_summary=exec_summary,
        findings=findings,
        risk_assessment=risk_assessment,
        recommendations=recommendations,
        analyst_notes=analyst_notes,
        created_by=current_user.username
    )
    db.session.add(new_report)
    db.session.flush()

    # Timeline Log for report
    t_rep = TimelineEntry(
        object_type="report",
        object_id=new_report.id,
        activity_type="Report Created",
        description=f"Intel report #{new_report.id} draft created by {current_user.username}.",
        operator=current_user.username
    )
    db.session.add(t_rep)
    db.session.commit()

    flash(f"Intelligence Report Draft #{new_report.id} created.", "success")
    return redirect(url_for("reports.view_report_details", report_id=new_report.id))

@reports_bp.route("/report/<int:report_id>")
@login_required
def view_report_details(report_id):
    report = db.get_or_404(IntelReport, report_id)
    
    # Check permissions
    if current_user.role != "admin" and report.created_by != current_user.username and report.status == "Draft":
        return "Access Denied", 403

    cases = Case.query.all()
    alerts = Alert.query.all()
    investigations = Investigation.query.all()
    
    # Load associated models
    case = db.session.get(Case, report.case_id) if report.case_id else None
    alert = db.session.get(Alert, report.alert_id) if report.alert_id else None
    investigation = db.session.get(Investigation, report.investigation_id) if report.investigation_id else None

    # Load report timeline
    timeline = TimelineEntry.query.filter_by(object_type="report", object_id=report_id).order_by(TimelineEntry.timestamp.desc()).all()

    return render_template(
        "report_details.html",
        report=report,
        case=case,
        alert=alert,
        investigation=investigation,
        timeline=timeline,
        cases=cases,
        alerts=alerts,
        investigations=investigations,
        current_user=current_user
    )

@reports_bp.route("/report/<int:report_id>/edit", methods=["POST"])
@login_required
def edit_report(report_id):
    report = db.get_or_404(IntelReport, report_id)
    if report.created_by != current_user.username and current_user.role != "admin":
        return "Access Denied", 403

    # Can only edit if in Draft status
    if report.status != "Draft" and current_user.role != "admin":
        flash("Submitted or Approved reports cannot be modified by officers.", "warning")
        return redirect(url_for("reports.view_report_details", report_id=report_id))

    report.report_title = request.form.get("title")
    report.report_type = request.form.get("report_type")
    
    case_id = request.form.get("case_id")
    alert_id = request.form.get("alert_id")
    investigation_id = request.form.get("investigation_id")
    
    c_val = int(case_id) if case_id else None
    a_val = int(alert_id) if alert_id else None
    i_val = int(investigation_id) if investigation_id else None

    # Check permission if linking case, alert, or investigation
    if current_user.role != "admin":
        if c_val:
            case_obj = db.session.get(Case, c_val)
            if not case_obj or case_obj.assigned_officer != current_user.username:
                flash("Access Denied: You cannot link this report to a case assigned to someone else.", "danger")
                return redirect(url_for("reports.view_report_details", report_id=report_id))
        if a_val:
            alert_obj = db.session.get(Alert, a_val)
            if not alert_obj or alert_obj.assigned_to != current_user.username:
                flash("Access Denied: You cannot link this report to an alert assigned to someone else.", "danger")
                return redirect(url_for("reports.view_report_details", report_id=report_id))
        if i_val:
            inv_obj = db.session.get(Investigation, i_val)
            if not inv_obj or inv_obj.assigned_officer != current_user.username:
                flash("Access Denied: You cannot link this report to an investigation assigned to someone else.", "danger")
                return redirect(url_for("reports.view_report_details", report_id=report_id))

    report.case_id = c_val
    report.alert_id = a_val
    report.investigation_id = i_val

    report.executive_summary = request.form.get("executive_summary")
    report.findings = request.form.get("findings")
    report.risk_assessment = request.form.get("risk_assessment")
    report.recommendations = request.form.get("recommendations")
    report.analyst_notes = request.form.get("analyst_notes")

    db.session.flush()

    t_rep = TimelineEntry(
        object_type="report",
        object_id=report.id,
        activity_type="Report Updated",
        description=f"Intel report contents modified by {current_user.username}.",
        operator=current_user.username
    )
    db.session.add(t_rep)
    db.session.commit()

    flash(f"Report #{report_id} specifications updated.", "success")
    return redirect(url_for("reports.view_report_details", report_id=report_id))

@reports_bp.route("/report/<int:report_id>/submit", methods=["POST"])
@login_required
def submit_report(report_id):
    report = db.get_or_404(IntelReport, report_id)
    if report.created_by != current_user.username and current_user.role != "admin":
        return "Access Denied", 403

    report.status = "Submitted"
    db.session.flush()

    # Timeline entry for report
    t_rep = TimelineEntry(
        object_type="report",
        object_id=report.id,
        activity_type="Report Submitted",
        description=f"Report submitted for administrative review.",
        operator=current_user.username
    )
    db.session.add(t_rep)

    # Link timelines to Alert/Case/Investigation if applicable
    if report.case_id:
        db.session.add(TimelineEntry(object_type="case", object_id=report.case_id, activity_type="Report Submitted", description=f"Intel Report #{report.id} submitted for review.", operator=current_user.username))
    if report.alert_id:
        db.session.add(TimelineEntry(object_type="alert", object_id=report.alert_id, activity_type="Report Submitted", description=f"Intel Report #{report.id} submitted for review.", operator=current_user.username))
    if report.investigation_id:
        db.session.add(TimelineEntry(object_type="investigation", object_id=report.investigation_id, activity_type="Report Submitted", description=f"Intel Report #{report.id} submitted for review.", operator=current_user.username))

    db.session.commit()
    flash(f"Report #{report_id} submitted for approval.", "success")
    return redirect(url_for("reports.view_report_details", report_id=report_id))

@reports_bp.route("/report/<int:report_id>/approve", methods=["POST"])
@login_required
def approve_report(report_id):
    if current_user.role != "admin":
        return "Access Denied", 403

    report = db.get_or_404(IntelReport, report_id)
    report.status = "Approved"
    db.session.flush()

    # Timeline entry for report
    t_rep = TimelineEntry(
        object_type="report",
        object_id=report.id,
        activity_type="Report Approved",
        description=f"Report evaluated and approved by Admin {current_user.username}.",
        operator=current_user.username
    )
    db.session.add(t_rep)

    # Link timelines to Alert/Case/Investigation if applicable
    if report.case_id:
        db.session.add(TimelineEntry(object_type="case", object_id=report.case_id, activity_type="Report Approved", description=f"Intel Report #{report.id} approved by admin.", operator=current_user.username))
    if report.alert_id:
        db.session.add(TimelineEntry(object_type="alert", object_id=report.alert_id, activity_type="Report Approved", description=f"Intel Report #{report.id} approved by admin.", operator=current_user.username))
    if report.investigation_id:
        db.session.add(TimelineEntry(object_type="investigation", object_id=report.investigation_id, activity_type="Report Approved", description=f"Intel Report #{report.id} approved by admin.", operator=current_user.username))

    # Notify creator of approval
    db.session.add(Notification(
        username=report.created_by,
        message=f"Intel Report #{report.id} ({report.report_title}) has been approved by Admin {current_user.username}.",
        notification_type="report_approved"
    ))

    db.session.commit()
    flash(f"Report #{report_id} approved.", "success")
    return redirect(url_for("reports.view_report_details", report_id=report_id))

@reports_bp.route("/report/<int:report_id>/archive", methods=["POST"])
@login_required
def archive_report(report_id):
    if current_user.role != "admin":
        return "Access Denied", 403

    report = db.get_or_404(IntelReport, report_id)
    db.session.delete(report)
    db.session.commit()

    flash(f"Report #{report_id} deleted and archived.", "info")
    return redirect(url_for("reports.reports"))
