from flask import Blueprint, render_template, request, redirect, url_for, flash, abort
from flask_login import login_required, current_user
from models import db, YouTubeAnalysis, Case, Alert, TimelineEntry
from services.youtube_service import YouTubeService
import json

youtube_bp = Blueprint("youtube", __name__)

@youtube_bp.route("/youtube")
@login_required
def search_cockpit():
    """
    Renders the YouTube search cockpit, including options to bind to Case/Alert.
    Shows the recent search history at the bottom.
    """
    prefilled_query = request.args.get("query", "")

    if current_user.role == "admin":
        active_cases = Case.query.filter(Case.status != "Closed").all()
    else:
        active_cases = Case.query.filter_by(assigned_officer=current_user.username).filter(Case.status != "Closed").all()
        
    active_alerts = Alert.query.filter(Alert.status != "Closed").all()

    # Query recent analyses
    recent_analyses = db.session.query(YouTubeAnalysis).order_by(YouTubeAnalysis.timestamp.desc()).limit(10).all()

    return render_template(
        "youtube_search.html",
        active_cases=active_cases,
        active_alerts=active_alerts,
        recent_analyses=recent_analyses,
        prefilled_query=prefilled_query,
        current_user=current_user
    )

@youtube_bp.route("/youtube/analyze", methods=["POST"])
@login_required
def analyze():
    """
    Runs the metadata extraction on target URL or ID, stores a snapshot, and links it.
    """
    query = request.form.get("query", "").strip()
    analysis_type = request.form.get("analysis_type", "auto")
    case_id_val = request.form.get("case_id")
    alert_id_val = request.form.get("alert_id")

    if not query:
        flash("Please enter a YouTube video URL, Shorts URL, handle, or ID.", "warning")
        return redirect(url_for("youtube.search_cockpit"))

    # Determine links
    case_id = int(case_id_val) if (case_id_val and case_id_val.isdigit()) else None
    alert_id = int(alert_id_val) if (alert_id_val and alert_id_val.isdigit()) else None

    try:
        # Launch metadata collection via YouTubeService
        analysis_result = YouTubeService.analyze(query, analysis_type)
        
        # Save snapshot
        record = YouTubeAnalysis(
            investigator=current_user.username,
            query=query,
            analysis_type=analysis_result["analysis_type"],
            raw_metadata=analysis_result["raw_metadata"],
            parsed_metadata=analysis_result["parsed_metadata"],
            summary=analysis_result["summary"],
            case_id=case_id,
            alert_id=alert_id
        )
        db.session.add(record)
        db.session.flush()

        # Add timeline entry if linked to a case
        if case_id:
            db.session.add(TimelineEntry(
                object_type="case",
                object_id=case_id,
                activity_type="YouTube Intel Snapshot",
                description=f"Preserved YouTube {record.analysis_type} snapshot for query '{query}' (Audit Record #{record.id}).",
                operator=current_user.username
            ))
            
        db.session.commit()
        flash(f"YouTube {record.analysis_type} metadata extracted and preserved successfully.", "success")
        return redirect(url_for("youtube.analysis_details", analysis_id=record.id))

    except Exception as e:
        db.session.rollback()
        flash(f"YouTube collection error: {str(e)}", "danger")
        return redirect(url_for("youtube.search_cockpit"))

@youtube_bp.route("/youtube/analysis/<int:analysis_id>")
@login_required
def analysis_details(analysis_id):
    """
    Renders details of a stored YouTube analysis snapshot.
    """
    record = db.session.get(YouTubeAnalysis, analysis_id)
    if not record:
        abort(404, description="YouTube Analysis Record Not Found")

    # Load cases/alerts for binding
    if current_user.role == "admin":
        cases = Case.query.all()
        alerts = Alert.query.all()
    else:
        cases = Case.query.filter_by(assigned_officer=current_user.username).all()
        alerts = Alert.query.filter_by(assigned_to=current_user.username).all()

    parsed = json.loads(record.parsed_metadata)

    return render_template(
        "youtube_result.html",
        record=record,
        parsed=parsed,
        cases=cases,
        alerts=alerts,
        current_user=current_user
    )

@youtube_bp.route("/youtube/analysis/<int:analysis_id>/notes", methods=["POST"])
@login_required
def update_notes(analysis_id):
    """
    Saves investigator remarks or notes directly to the snapshot record.
    """
    record = db.session.get(YouTubeAnalysis, analysis_id)
    if not record:
        abort(404, description="YouTube Analysis Record Not Found")

    notes = request.form.get("analyst_notes", "").strip()
    record.analyst_notes = notes
    db.session.commit()
    flash("Investigator forensic remarks updated.", "success")
    return redirect(url_for("youtube.analysis_details", analysis_id=analysis_id))

@youtube_bp.route("/youtube/analysis/<int:analysis_id>/attach", methods=["POST"])
@login_required
def attach_record(analysis_id):
    """
    Binds the analysis retrospectively to a Case or Alert profile.
    """
    record = db.session.get(YouTubeAnalysis, analysis_id)
    if not record:
        abort(404, description="YouTube Analysis Record Not Found")

    case_id_val = request.form.get("case_id")
    alert_id_val = request.form.get("alert_id")

    if case_id_val:
        case_id = int(case_id_val)
        case = db.session.get(Case, case_id)
        if not case:
            flash("Target Case not found.", "danger")
            return redirect(url_for("youtube.analysis_details", analysis_id=analysis_id))
            
        # IDOR check
        if current_user.role != "admin" and case.assigned_officer != current_user.username:
            return "Access Denied", 403

        record.case_id = case_id
        db.session.add(TimelineEntry(
            object_type="case",
            object_id=case_id,
            activity_type="YouTube Intel Linked",
            description=f"Attached YouTube {record.analysis_type} snapshot (Query: '{record.query}') to Case portfolio.",
            operator=current_user.username
        ))
        flash("Analysis snapshot attached to Case portfolio.", "success")

    elif alert_id_val:
        alert_id = int(alert_id_val)
        alert = db.session.get(Alert, alert_id)
        if not alert:
            flash("Target Alert not found.", "danger")
            return redirect(url_for("youtube.analysis_details", analysis_id=analysis_id))

        if current_user.role != "admin" and alert.assigned_to != current_user.username:
            return "Access Denied", 403

        record.alert_id = alert_id
        flash("Analysis snapshot linked to Alert profile.", "success")

    db.session.commit()
    return redirect(url_for("youtube.analysis_details", analysis_id=analysis_id))

@youtube_bp.route("/youtube/analysis/<int:analysis_id>/delete", methods=["POST"])
@login_required
def delete_analysis(analysis_id):
    """
    Removes the analysis log entry from the database database.
    """
    record = db.session.get(YouTubeAnalysis, analysis_id)
    if not record:
        abort(404, description="YouTube Analysis Record Not Found")

    # Only admins or the investigator who ran it can delete
    if current_user.role != "admin" and record.investigator != current_user.username:
        abort(403, description="Access Denied")

    case_id = record.case_id
    db.session.delete(record)
    
    # Audit log to Case if applicable
    if case_id:
        db.session.add(TimelineEntry(
            object_type="case",
            object_id=case_id,
            activity_type="YouTube Intel Deleted",
            description=f"Removed linked YouTube snapshot (Query target: '{record.query}') from portfolio.",
            operator=current_user.username
        ))

    db.session.commit()
    flash("YouTube analysis snapshot deleted.", "info")
    return redirect(url_for("youtube.search_cockpit"))

@youtube_bp.route("/youtube/history")
@login_required
def history():
    """
    Lists the complete audit trail of YouTube investigations query lookups.
    """
    analyses = db.session.query(YouTubeAnalysis).order_by(YouTubeAnalysis.timestamp.desc()).all()
    return render_template(
        "youtube_history.html",
        analyses=analyses,
        current_user=current_user
    )
