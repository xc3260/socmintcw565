from flask import Blueprint, render_template
from flask_login import login_required, current_user
from models import Alert, Case, Investigation, IntelReport, User, db, TelegramMessage
from sqlalchemy import func
from datetime import datetime

analytics_bp = Blueprint("analytics", __name__)

@analytics_bp.route("/analytics")
@login_required
def analytics():
    # Enforce access permissions (both roles can view, but admin views all while officer views statistics, or let everyone view general charts)
    
    # 1. Platform Statistics Metrics
    total_alerts = Alert.query.count()
    open_alerts = Alert.query.filter_by(status="New").count()
    escalated_alerts = Alert.query.filter_by(status="Escalated").count()
    
    total_cases = Case.query.count()
    open_cases = Case.query.filter(Case.status.in_(["Open", "Assigned", "Investigating"])).count()
    closed_cases = Case.query.filter_by(status="Closed").count()
    
    active_investigations = Investigation.query.filter(Investigation.status.in_(["Pending", "Active"])).count()
    reports_generated = IntelReport.query.count()

    # 2. Alerts Severity breakdown (for Distribution chart)
    severity_stats = db.session.query(
        Alert.severity, func.count(Alert.id)
    ).group_by(Alert.severity).all()
    
    severities = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for sev, cnt in severity_stats:
        if sev in severities:
            severities[sev] = cnt

    # 3. Investigation volume breakdown
    inv_stats = db.session.query(
        Investigation.target_type, func.count(Investigation.id)
    ).group_by(Investigation.target_type).all()

    inv_types = {"Username": 0, "Email": 0, "Domain": 0, "Social Media": 0}
    for t_type, cnt in inv_stats:
        if t_type in inv_types:
            inv_types[t_type] = cnt

    # 4. Reports statistics status breakdown
    rep_stats = db.session.query(
        IntelReport.status, func.count(IntelReport.id)
    ).group_by(IntelReport.status).all()
    
    report_statuses = {"Draft": 0, "Submitted": 0, "Approved": 0}
    for stat, cnt in rep_stats:
        if stat in report_statuses:
            report_statuses[stat] = cnt

    # 5. Telegram Message Category breakdown
    telegram_cat_stats = db.session.query(
        TelegramMessage.category, func.count(TelegramMessage.id)
    ).group_by(TelegramMessage.category).all()
    
    telegram_categories = {"Investment Scam": 0, "Phishing": 0, "Financial Fraud": 0, "Impersonation": 0, "Clean": 0}
    for cat, cnt in telegram_cat_stats:
        if cat in telegram_categories:
            telegram_categories[cat] = cnt

    # 6. Cases Priority breakdown
    case_priority_stats = db.session.query(
        Case.priority, func.count(Case.id)
    ).group_by(Case.priority).all()
    
    case_priorities = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for prio, cnt in case_priority_stats:
        if prio in case_priorities:
            case_priorities[prio] = cnt
            
    # 7. Cases Status breakdown
    case_status_stats = db.session.query(
        Case.status, func.count(Case.id)
    ).group_by(Case.status).all()
    
    case_statuses = {"Open": 0, "Assigned": 0, "Investigating": 0, "Awaiting Review": 0, "Closed": 0}
    for stat, cnt in case_status_stats:
        if stat in case_statuses:
            case_statuses[stat] = cnt

    # Extra parameters required by analytics.html
    avg_risk = db.session.query(func.avg(Alert.risk_score)).scalar() or 0
    avg_risk = round(float(avg_risk), 1)

    officer_cases = db.session.query(
        Case.assigned_officer, func.count(Case.id)
    ).filter(Case.assigned_officer != None, Case.status != "Closed").group_by(Case.assigned_officer).all()

    return render_template(
        "analytics.html",
        total_alerts=total_alerts,
        open_alerts=open_alerts,
        escalated_alerts=escalated_alerts,
        total_cases=total_cases,
        open_cases=open_cases,
        closed_cases=closed_cases,
        active_investigations=active_investigations,
        reports_generated=reports_generated,
        resolved_cases=closed_cases,
        investigations_count=Investigation.query.count(),
        avg_risk=avg_risk,
        officer_cases=officer_cases,
        severities=severities,
        inv_types=inv_types,
        report_statuses=report_statuses,
        telegram_categories=telegram_categories,
        case_priorities=case_priorities,
        case_statuses=case_statuses,
        current_user=current_user
    )

@analytics_bp.route("/performance")
@login_required
def performance():
    # Load all standard officer accounts
    officers = User.query.filter_by(role="officer").all()
    
    leaderboard = []
    total_assigned_a = 0
    total_closed_a = 0
    total_assigned_c = 0
    total_closed_c = 0
    total_completed_i = 0
    total_submitted_r = 0

    for off in officers:
        name = off.username
        
        # Calculate individual performance metrics
        a_assigned = Alert.query.filter_by(assigned_to=name).count()
        a_closed = Alert.query.filter_by(assigned_to=name, status="Closed").count()
        
        c_assigned = Case.query.filter_by(assigned_officer=name).count()
        c_closed = Case.query.filter_by(assigned_officer=name, status="Closed").count()
        
        i_completed = Investigation.query.filter_by(assigned_officer=name, status="Completed").count()
        
        r_submitted = IntelReport.query.filter(
            IntelReport.created_by == name, 
            IntelReport.status.in_(["Submitted", "Approved"])
        ).count()

        # Update totals
        total_assigned_a += a_assigned
        total_closed_a += a_closed
        total_assigned_c += c_assigned
        total_closed_c += c_closed
        total_completed_i += i_completed
        total_submitted_r += r_submitted

        # Productivity Score Formula: Closed cases (15pts) + Closed Alerts (5pts) + OSINT completed (10pts) + Reports submitted (15pts)
        productivity_score = (c_closed * 15) + (a_closed * 5) + (i_completed * 10) + (r_submitted * 15)

        leaderboard.append({
            "name": name,
            "alerts_assigned": a_assigned,
            "alerts_closed": a_closed,
            "cases_assigned": c_assigned,
            "cases_closed": c_closed,
            "investigations_completed": i_completed,
            "reports_submitted": r_submitted,
            "productivity": productivity_score
        })

    # Sort leaderboard by productivity score desc
    leaderboard = sorted(leaderboard, key=lambda x: x["productivity"], reverse=True)

    # Compile Monthly Statistics Summary (demonstration statistics)
    monthly_stats = {
        "active_month": datetime.now().strftime("%B %Y"),
        "total_assigned_alerts": total_assigned_a,
        "total_closed_alerts": total_closed_a,
        "total_assigned_cases": total_assigned_c,
        "total_closed_cases": total_closed_c,
        "total_completed_investigations": total_completed_i,
        "total_submitted_reports": total_submitted_r
    }

    return render_template(
        "performance.html",
        leaderboard=leaderboard,
        monthly_stats=monthly_stats,
        current_user=current_user
    )
