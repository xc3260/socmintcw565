from flask import Blueprint, render_template, request, redirect, url_for, flash, Response
from flask_login import login_required, current_user
from models import db, ToolExecution, Case, Alert, User, TimelineEntry
from services.osint_wrapper import OsintWrapperService
from datetime import datetime, timezone

osint_bp = Blueprint("osint", __name__)

@osint_bp.route("/osint")
@login_required
def workspace():
    """
    Renders the analyst OSINT workstation containing tools interfaces.
    Passes lists of active cases/alerts for context association.
    """
    # Load case and alert options for contextual binding
    if current_user.role == "admin":
        active_cases = Case.query.filter(Case.status != "Closed").all()
    else:
        active_cases = Case.query.filter_by(assigned_officer=current_user.username).filter(Case.status != "Closed").all()
        
    active_alerts = Alert.query.filter(Alert.status != "Closed").all()
    
    # Pre-populate fields based on request arguments (e.g. from case links)
    prefilled_target = request.args.get("target", "")
    prefilled_tool = request.args.get("tool", "")
    prefilled_case = request.args.get("case_id", "")
    prefilled_alert = request.args.get("alert_id", "")

    return render_template(
        "osint_tools.html",
        active_cases=active_cases,
        active_alerts=active_alerts,
        prefilled_target=prefilled_target,
        prefilled_tool=prefilled_tool,
        prefilled_case=prefilled_case,
        prefilled_alert=prefilled_alert,
        current_user=current_user
    )

@osint_bp.route("/osint/run", methods=["POST"])
@login_required
def run_tool_route():
    """
    POST route to launch a selected OSINT tool scanning script.
    """
    tool_name = request.form.get("tool_name")
    query = request.form.get("query", "").strip()
    case_id_val = request.form.get("case_id")
    alert_id_val = request.form.get("alert_id")

    # Parse optional links
    case_id = int(case_id_val) if (case_id_val and case_id_val.isdigit()) else None
    alert_id = int(alert_id_val) if (alert_id_val and alert_id_val.isdigit()) else None

    if not tool_name or not query:
        flash("Tool name and query parameter are required.", "danger")
        return redirect(url_for("osint.workspace"))

    try:
        # Launch using wrapper service
        record = OsintWrapperService.run_tool(
            tool_name=tool_name,
            query=query,
            username=current_user.username,
            case_id=case_id,
            alert_id=alert_id
        )
        flash(f"Tool {tool_name} execution completed successfully.", "success")
        return redirect(url_for("osint.execution_details", exec_id=record.id))
        
    except ValueError as ve:
        flash(str(ve), "danger")
        return redirect(url_for("osint.workspace"))
    except Exception as e:
        flash(f"Scan launch error: {str(e)}", "danger")
        return redirect(url_for("osint.workspace"))

@osint_bp.route("/osint/execution/<int:exec_id>")
@login_required
def execution_details(exec_id):
    """
    Shows detail page containing standard outputs, duration, and metrics.
    """
    record = db.get_or_404(ToolExecution, exec_id)
    
    # Context cases for retrospective linking
    if current_user.role == "admin":
        cases = Case.query.all()
        alerts = Alert.query.all()
    else:
        cases = Case.query.filter_by(assigned_officer=current_user.username).all()
        alerts = Alert.query.filter_by(assigned_to=current_user.username).all()

    return render_template(
        "osint_details.html",
        record=record,
        cases=cases,
        alerts=alerts,
        current_user=current_user
    )

@osint_bp.route("/osint/execution/<int:exec_id>/download")
@login_required
def download_logs(exec_id):
    """
    Generates text download response containing raw stdout/stderr logs.
    """
    record = db.get_or_404(ToolExecution, exec_id)
    filename = f"osint_log_{record.tool_name}_{record.id}.txt"
    log_content = (
        f"SOCMINT Intel OSINT Tool Log - Downloaded at {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"--------------------------------------------------------------------------------\n"
        f"Tool Name     : {record.tool_name}\n"
        f"Query Target  : {record.query}\n"
        f"Executed By   : {record.executed_by}\n"
        f"Time Created  : {record.created_at.strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"Duration (sec): {record.execution_time}s\n"
        f"Status        : {record.status}\n"
        f"Summary       : {record.result_summary}\n"
        f"--------------------------------------------------------------------------------\n\n"
        f"{record.raw_output or 'No logs recorded.'}"
    )
    
    return Response(
        log_content,
        mimetype="text/plain",
        headers={"Content-disposition": f"attachment; filename={filename}"}
    )

@osint_bp.route("/osint/execution/<int:exec_id>/attach", methods=["POST"])
@login_required
def attach_execution(exec_id):
    """
    Retrospectively link an execution to a case or alert.
    """
    record = db.get_or_404(ToolExecution, exec_id)
    case_id_val = request.form.get("case_id")
    alert_id_val = request.form.get("alert_id")

    if case_id_val:
        case_id = int(case_id_val)
        case = db.get_or_404(Case, case_id)
        
        # IDOR check
        if current_user.role != "admin" and case.assigned_officer != current_user.username:
            return "Access Denied", 403
            
        record.case_id = case_id
        db.session.add(TimelineEntry(
            object_type="case",
            object_id=case_id,
            activity_type="OSINT Log Attached",
            description=f"Attached previous {record.tool_name} scan output (Target: {record.query}) to case portfolio.",
            operator=current_user.username
        ))
        flash("Scan execution successfully attached to Case file.", "success")
        
    elif alert_id_val:
        alert_id = int(alert_id_val)
        alert = db.get_or_404(Alert, alert_id)
        
        if current_user.role != "admin" and alert.assigned_to != current_user.username:
            return "Access Denied", 403
            
        record.alert_id = alert_id
        flash("Scan execution successfully attached to Alert signal.", "success")

    db.session.commit()
    return redirect(url_for("osint.execution_details", exec_id=record.id))

@osint_bp.route("/osint/history")
@login_required
def history():
    """
    Renders past execution runs log.
    """
    executions = db.session.query(ToolExecution).order_by(ToolExecution.created_at.desc()).all()
    return render_template(
        "osint_history.html",
        executions=executions,
        current_user=current_user
    )
