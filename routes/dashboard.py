from flask import Blueprint, render_template, redirect, url_for, flash, request
from flask_login import login_required, current_user
from models import Alert, Case, Investigation, TimelineEntry, User, db, Notification, MonitoredEntity, CaseEvidence, CaseNote, TelegramMessage, ToolExecution, YouTubeAnalysis
from datetime import datetime, timezone
from sqlalchemy import func
import hashlib
import json

dashboard_bp = Blueprint("dashboard", __name__)

@dashboard_bp.route("/dashboard")
@login_required
def dashboard():
    username = current_user.username

    # Calculate metrics based on Operator Roles
    if current_user.role == "admin":
        new_alerts = Alert.query.filter_by(status="New").count()
        active_cases = Case.query.filter(Case.status.in_(["Open", "Assigned", "Investigating"])).count()
        active_investigations = Investigation.query.filter_by(status="Active").count()
        escalated_alerts = Alert.query.filter_by(status="Escalated").count()
        critical_cases = Case.query.filter(Case.priority == "Critical", Case.status != "Closed").count()
        available_cases_count = Case.query.filter_by(assigned_officer=None).filter(Case.status != "Closed").count()
        
        # Admin activity feed sees all
        recent_activity = TimelineEntry.query.order_by(TimelineEntry.timestamp.desc()).limit(10).all()
    else:
        new_alerts = Alert.query.filter_by(status="New", assigned_to=username).count()
        active_cases = Case.query.filter(
            Case.assigned_officer == username, 
            Case.status.in_(["Open", "Assigned", "Investigating"])
        ).count()
        active_investigations = Investigation.query.filter_by(assigned_officer=username, status="Active").count()
        escalated_alerts = Alert.query.filter_by(status="Escalated", assigned_to=username).count()
        critical_cases = Case.query.filter(
            Case.assigned_officer == username, 
            Case.priority == "Critical", 
            Case.status != "Closed"
        ).count()
        available_cases_count = Case.query.filter_by(assigned_officer=None).filter(Case.status != "Closed").count()

        # Officer activity feed filters relevant actions
        recent_activity = TimelineEntry.query.filter(
            (TimelineEntry.operator == username) | 
            (TimelineEntry.description.like(f"%{username}%"))
        ).order_by(TimelineEntry.timestamp.desc()).limit(10).all()

    # Officer Load Activity mapping (Visible to all)
    officer_stats = []
    officers = User.query.filter_by(role="officer").all()
    for off in officers:
        assigned_c = Case.query.filter_by(assigned_officer=off.username).count()
        assigned_a = Alert.query.filter_by(assigned_to=off.username).count()
        officer_stats.append({
            "username": off.username,
            "cases_count": assigned_c,
            "alerts_count": assigned_a
        })

    # Telegram Stats
    total_telegram = TelegramMessage.query.count()
    flagged_telegram = TelegramMessage.query.filter_by(status="Flagged").count()
    clean_telegram = TelegramMessage.query.filter_by(status="Clean").count()
    
    # Recent flagged telegram messages
    recent_flagged_messages = TelegramMessage.query.filter_by(status="Flagged").order_by(TelegramMessage.created_at.desc()).limit(5).all()

    # OSINT Telemetry
    total_osint = db.session.query(ToolExecution).count()
    completed_osint = db.session.query(ToolExecution).filter_by(status="Completed").count()
    osint_success_rate = round((completed_osint / total_osint * 100), 1) if total_osint > 0 else 0.0

    # Most used tools
    most_used_query = db.session.query(
        ToolExecution.tool_name, func.count(ToolExecution.id)
    ).group_by(ToolExecution.tool_name).order_by(func.count(ToolExecution.id).desc()).limit(3).all()
    most_used_tools = [{"name": name, "count": count} for name, count in most_used_query]

    # Recent executions
    recent_osint_executions = db.session.query(ToolExecution).order_by(ToolExecution.created_at.desc()).limit(5).all()

    # YouTube OSINT Telemetry
    total_youtube = db.session.query(YouTubeAnalysis).count()
    flagged_youtube = db.session.query(YouTubeAnalysis).filter(
        YouTubeAnalysis.summary.like("%scam%") | YouTubeAnalysis.summary.like("%high-risk%")
    ).count()
    recent_youtube = db.session.query(YouTubeAnalysis).order_by(YouTubeAnalysis.timestamp.desc()).limit(5).all()
    
    most_investigated_query = db.session.query(
        YouTubeAnalysis.query, func.count(YouTubeAnalysis.id)
    ).filter(YouTubeAnalysis.analysis_type == 'channel').group_by(YouTubeAnalysis.query).order_by(func.count(YouTubeAnalysis.id).desc()).limit(3).all()
    most_investigated_channels = [{"query": query, "count": count} for query, count in most_investigated_query]

    return render_template(
        "dashboard.html",
        new_alerts=new_alerts,
        active_cases=active_cases,
        active_investigations=active_investigations,
        escalated_alerts=escalated_alerts,
        critical_cases=critical_cases,
        available_cases_count=available_cases_count,
        recent_activity=recent_activity,
        officer_stats=officer_stats,
        current_user=current_user,
        total_telegram=total_telegram,
        flagged_telegram=flagged_telegram,
        clean_telegram=clean_telegram,
        recent_flagged_messages=recent_flagged_messages,
        total_osint=total_osint,
        osint_success_rate=osint_success_rate,
        most_used_tools=most_used_tools,
        recent_osint_executions=recent_osint_executions,
        total_youtube=total_youtube,
        flagged_youtube=flagged_youtube,
        recent_youtube=recent_youtube,
        most_investigated_channels=most_investigated_channels
    )

@dashboard_bp.route("/notifications/read-all", methods=["POST"])
@login_required
def read_all_notifications():
    unread_notifs = Notification.query.filter_by(username=current_user.username, is_read=False).all()
    for notif in unread_notifs:
        notif.is_read = True
    db.session.commit()
    flash("All notifications marked as read.", "success")
    return redirect(request.referrer or url_for("dashboard.dashboard"))

@dashboard_bp.route("/search", methods=["GET", "POST"])
@login_required
def global_search():
    query = request.args.get("query", "").strip() or request.form.get("query", "").strip()
    query_indicators = []
    
    search_image = request.files.get("search_image")
    matching_cases = []
    matching_alerts = []
    matching_investigations = []
    matching_evidence = []
    
    # 1. If an image is uploaded for search:
    if search_image and search_image.filename:
        file_bytes = search_image.read()
        sha256_hash = hashlib.sha256(file_bytes).hexdigest()
        query = f"Image Hash: {sha256_hash}"
        
        # Look for evidence matching this hash
        matching_evidence = CaseEvidence.query.filter(
            CaseEvidence.metadata_json.like(f"%{sha256_hash}%")
        ).all()
        
        # Find cases containing this matching evidence
        case_ids = set([ev.case_id for ev in matching_evidence])
        matching_cases = Case.query.filter(Case.id.in_(case_ids)).all() if case_ids else []
        
    elif query:
        # Extract indicators from the query itself
        from utils.indicators import extract_indicators
        query_indicators = extract_indicators(query)
        
        # Perform standard searches
        matching_cases = Case.query.filter(
            Case.case_title.ilike(f"%{query}%") | Case.description.ilike(f"%{query}%")
        ).all()
        
        matching_alerts = Alert.query.filter(
            Alert.username.ilike(f"%{query}%") | Alert.raw_message.ilike(f"%{query}%") | Alert.alert_type.ilike(f"%{query}%")
        ).all()
        
        matching_investigations = Investigation.query.filter(
            Investigation.target.ilike(f"%{query}%") | Investigation.results_json.ilike(f"%{query}%")
        ).all()
        
        matching_evidence = CaseEvidence.query.filter(
            CaseEvidence.title.ilike(f"%{query}%") | CaseEvidence.description.ilike(f"%{query}%") | 
            CaseEvidence.associated_entity.ilike(f"%{query}%") | CaseEvidence.tags.ilike(f"%{query}%") |
            CaseEvidence.annotation.ilike(f"%{query}%")
        ).all()
        
    else:
        flash("Search query or image cannot be empty.", "warning")
        return redirect(request.referrer or url_for("dashboard.dashboard"))
        
    # Find additional cases/alerts that contain matching indicators if the query itself is an indicator
    indicator_matches = []
    for ind in query_indicators:
        val = ind["value"]
        # Search alerts, notes, evidence containing this indicator value
        alerts = Alert.query.filter(Alert.username.ilike(f"%{val}%") | Alert.raw_message.ilike(f"%{val}%")).all()
        cases = Case.query.filter(Case.case_title.ilike(f"%{val}%") | Case.description.ilike(f"%{val}%")).all()
        # Also lookup by notes
        notes = CaseNote.query.filter(CaseNote.note_text.ilike(f"%{val}%")).all()
        for note in notes:
            c = db.session.get(Case, note.case_id)
            if c and c not in cases:
                cases.append(c)
        # Also evidence
        ev = CaseEvidence.query.filter(CaseEvidence.description.ilike(f"%{val}%") | CaseEvidence.associated_entity.ilike(f"%{val}%")).all()
        for item in ev:
            c = db.session.get(Case, item.case_id)
            if c and c not in cases:
                cases.append(c)
                
        indicator_matches.append({
            "indicator": ind,
            "alerts": alerts,
            "cases": cases
        })
        
    # Persistent search execution audit timeline logs if search is conducted under case context
    case_context_id = request.args.get("case_context_id") or request.form.get("case_context_id")
    if case_context_id:
        try:
            t_search = TimelineEntry(
                object_type="case",
                object_id=int(case_context_id),
                activity_type="Search Executed",
                description=f"OSINT query executed: '{query}'",
                operator=current_user.username
            )
            db.session.add(t_search)
            db.session.commit()
        except Exception as e:
            print(f"Failed to log search timeline: {e}")

    return render_template(
        "search_results.html",
        query=query,
        query_indicators=query_indicators,
        cases=matching_cases,
        alerts=matching_alerts,
        investigations=matching_investigations,
        evidence=matching_evidence,
        indicator_matches=indicator_matches,
        current_user=current_user
    )

@dashboard_bp.route("/watchlist")
@login_required
def watchlist():
    monitored = MonitoredEntity.query.order_by(MonitoredEntity.created_at.desc()).all()
    return render_template(
        "watchlist.html",
        monitored=monitored,
        current_user=current_user
    )

@dashboard_bp.route("/watchlist/toggle", methods=["POST"])
@login_required
def watchlist_toggle():
    target = request.form.get("target")
    target_type = request.form.get("target_type", "Username").strip()
    
    if not target:
        flash("Target cannot be empty.", "danger")
        return redirect(request.referrer or url_for("dashboard.watchlist"))
        
    # Check if already monitored
    existing = MonitoredEntity.query.filter_by(target=target, created_by=current_user.username).first()
    if existing:
        db.session.delete(existing)
        db.session.commit()
        flash(f"Stopped monitoring: {target}", "info")
    else:
        new_mon = MonitoredEntity(
            target=target,
            target_type=target_type,
            created_by=current_user.username
        )
        db.session.add(new_mon)
        db.session.commit()
        flash(f"Now monitoring target: {target} ({target_type})", "success")
        
    return redirect(request.referrer or url_for("dashboard.watchlist"))

@dashboard_bp.route("/watchlist/simulate-activity", methods=["POST"])
@login_required
def watchlist_simulate():
    import random
    monitored = MonitoredEntity.query.all()
    if not monitored:
        flash("Watchlist is empty. Add monitored targets first.", "warning")
        return redirect(url_for("dashboard.watchlist"))
        
    target_item = random.choice(monitored)
    target_item.status = "Alerted"
    target_item.last_checked = datetime.now(timezone.utc).replace(tzinfo=None)
    
    # Create alert
    new_alert = Alert(
        platform="Intake/Watchdog",
        username=target_item.target,
        alert_type="Watchlist Change",
        severity="High",
        status="New",
        risk_score=75,
        explanation=f"Activity alert triggered for monitored target: {target_item.target}",
        raw_message=f"Forensic sensor matched new public activity registry for {target_item.target_type}: '{target_item.target}' on external threat forums."
    )
    db.session.add(new_alert)
    db.session.flush()
    
    # Add timeline log for alert
    t_alert = TimelineEntry(
        object_type="alert",
        object_id=new_alert.id,
        activity_type="Alert Ingested",
        description=f"Sensor triggered for watched target: {target_item.target}.",
        operator="sensor_service"
    )
    db.session.add(t_alert)
    
    # Notification
    db.session.add(Notification(
        username=current_user.username,
        message=f"🔔 Watchdog Alert: Tracked {target_item.target_type} '{target_item.target}' changed status on external feed.",
        notification_type="alert_escalated"
    ))
    
    db.session.commit()
    flash(f"Simulation run: Activity alert created for {target_item.target}!", "success")
    return redirect(url_for("dashboard.watchlist"))
