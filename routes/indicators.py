from flask import Blueprint, render_template, request, redirect, url_for, flash, abort
from flask_login import login_required, current_user
from models import db, Indicator, Case, TimelineEntry
from services.elasticsearch_service import ElasticsearchService
from utils.audit import log_audit_event
from datetime import datetime, timezone

indicators_bp = Blueprint("indicators", __name__)

@indicators_bp.route("/indicators")
@login_required
def list_indicators():
    """
    Renders the IOC Search and Management directory.
    Uses Elasticsearch with SQLite fallback.
    """
    query_str = request.args.get("query", "").strip()
    ioc_type = request.args.get("type", "").strip()
    severity = request.args.get("severity", "").strip()
    sort_field = request.args.get("sort_field", "created_at").strip()
    sort_order = request.args.get("sort_order", "desc").strip()
    page = request.args.get("page", 1, type=int)
    per_page = 15

    # Build term filters
    filters = {}
    if ioc_type:
        filters["type"] = ioc_type
    if severity:
        filters["severity"] = severity

    # Execute search via service (uses SQL fallback if offline)
    results, total, is_es = ElasticsearchService.search_indicators(
        query_str=query_str,
        filters=filters,
        sort_field=sort_field,
        sort_order=sort_order,
        page=page,
        per_page=per_page
    )

    cases = Case.query.all()

    return render_template(
        "indicators.html",
        indicators=results,
        total=total,
        page=page,
        per_page=per_page,
        query=query_str,
        selected_type=ioc_type,
        selected_severity=severity,
        sort_field=sort_field,
        sort_order=sort_order,
        is_es=is_es,
        cases=cases,
        current_user=current_user
    )

@indicators_bp.route("/indicator/create", methods=["POST"])
@login_required
def create_indicator():
    value = request.form.get("value", "").strip()
    ioc_type = request.form.get("type", "Domain").strip()
    severity = request.form.get("severity", "Medium").strip()
    confidence = request.form.get("confidence", 50, type=int)
    source = request.form.get("source", "Manual Analysis").strip()
    description = request.form.get("description", "").strip()
    tags = request.form.get("tags", "").strip()
    case_id_val = request.form.get("case_id")

    if not value or not ioc_type:
        flash("Indicator value and type are required.", "danger")
        return redirect(url_for("indicators.list_indicators"))

    # Duplicate check
    existing = Indicator.query.filter_by(value=value).first()
    if existing:
        flash(f"Indicator '{value}' already exists.", "warning")
        return redirect(url_for("indicators.list_indicators"))

    case_id = int(case_id_val) if (case_id_val and case_id_val.isdigit()) else None

    ind = Indicator(
        value=value,
        type=ioc_type,
        severity=severity,
        confidence=confidence,
        source=source,
        description=description,
        tags=tags,
        case_id=case_id,
        created_by=current_user.username
    )
    db.session.add(ind)
    db.session.commit()

    # Index in Elasticsearch
    ElasticsearchService.index_indicator(ind)

    # Log Audit
    log_audit_event("IOC Modification", f"Created indicator '{value}' ({ioc_type}).")

    if case_id:
        db.session.add(TimelineEntry(
            object_type="case",
            object_id=case_id,
            activity_type="Indicator Linked",
            description=f"Linked indicator '{value}' to case portfolio.",
            operator=current_user.username
        ))
        db.session.commit()

    flash(f"Indicator '{value}' created successfully.", "success")
    return redirect(url_for("indicators.list_indicators"))

@indicators_bp.route("/indicator/<int:id>/edit", methods=["POST"])
@login_required
def edit_indicator(id):
    ind = db.get_or_404(Indicator, id)
    
    ind.severity = request.form.get("severity", "Medium").strip()
    ind.confidence = request.form.get("confidence", 50, type=int)
    ind.source = request.form.get("source", "").strip()
    ind.description = request.form.get("description", "").strip()
    ind.tags = request.form.get("tags", "").strip()

    case_id_val = request.form.get("case_id")
    case_id = int(case_id_val) if (case_id_val and case_id_val.isdigit()) else None
    
    old_case_id = ind.case_id
    ind.case_id = case_id

    db.session.commit()

    # Update in Elasticsearch
    ElasticsearchService.index_indicator(ind)

    # Log Audit
    log_audit_event("IOC Modification", f"Updated indicator '{ind.value}' parameters.")

    if case_id and case_id != old_case_id:
        db.session.add(TimelineEntry(
            object_type="case",
            object_id=case_id,
            activity_type="Indicator Linked",
            description=f"Linked indicator '{ind.value}' to case portfolio.",
            operator=current_user.username
        ))
        db.session.commit()

    flash(f"Indicator '{ind.value}' updated.", "success")
    return redirect(url_for("indicators.list_indicators"))

@indicators_bp.route("/indicator/<int:id>/delete", methods=["POST"])
@login_required
def delete_indicator(id):
    ind = db.get_or_404(Indicator, id)
    val = ind.value

    # Delete from index
    ElasticsearchService.delete_indicator(id)

    db.session.delete(ind)
    db.session.commit()

    # Log Audit
    log_audit_event("IOC Modification", f"Deleted indicator '{val}'.")

    flash(f"Indicator '{val}' removed successfully.", "info")
    return redirect(url_for("indicators.list_indicators"))
