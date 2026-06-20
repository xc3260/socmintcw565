from flask import Blueprint, jsonify, request
from flask_login import login_required, current_user
from models import db, Indicator, Case, IntelReport, ThreatFeed, Alert, Investigation
from services.feed_service import FeedService
from services.elasticsearch_service import ElasticsearchService
from utils.audit import log_audit_event
from sqlalchemy import func

api_bp = Blueprint("api", __name__)

@api_bp.route("/api/v1/stats", methods=["GET"])
@login_required
def get_stats():
    """
    Returns dashboard statistics JSON payload.
    """
    total_ioc = Indicator.query.count()
    active_cases = Case.query.filter(Case.status != "Closed").count()
    total_feeds = ThreatFeed.query.count()
    
    # Calculate severity stats
    severity_query = db.session.query(
        Indicator.severity, func.count(Indicator.id)
    ).group_by(Indicator.severity).all()
    severity_dist = {r[0]: r[1] for r in severity_query}

    # Calculate type stats
    type_query = db.session.query(
        Indicator.type, func.count(Indicator.id)
    ).group_by(Indicator.type).all()
    type_dist = {r[0]: r[1] for r in type_query}

    return jsonify({
        "status": "success",
        "data": {
            "total_indicators": total_ioc,
            "active_cases": active_cases,
            "total_threat_feeds": total_feeds,
            "severity_distribution": severity_dist,
            "ioc_type_distribution": type_dist
        }
    })

@api_bp.route("/api/v1/indicators", methods=["GET"])
@login_required
def get_indicators():
    """
    Query indicators with optional filters.
    """
    query_str = request.args.get("query", "").strip()
    ioc_type = request.args.get("type", "").strip()
    severity = request.args.get("severity", "").strip()
    page = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 20, type=int)

    filters = {}
    if ioc_type:
        filters["type"] = ioc_type
    if severity:
        filters["severity"] = severity

    results, total, is_es = ElasticsearchService.search_indicators(
        query_str=query_str,
        filters=filters,
        page=page,
        per_page=per_page
    )

    return jsonify({
        "status": "success",
        "total": total,
        "page": page,
        "per_page": per_page,
        "is_elasticsearch": is_es,
        "data": results
    })

@api_bp.route("/api/v1/indicators", methods=["POST"])
@login_required
def post_indicator():
    """
    Create a new threat indicator.
    """
    data = request.get_json() or {}
    value = data.get("value", "").strip()
    ioc_type = data.get("type", "").strip()
    
    if not value or not ioc_type:
        return jsonify({"status": "error", "message": "value and type are required fields"}), 400

    existing = Indicator.query.filter_by(value=value).first()
    if existing:
        return jsonify({"status": "error", "message": f"Indicator '{value}' already exists."}), 409

    ind = Indicator(
        value=value,
        type=ioc_type,
        severity=data.get("severity", "Medium"),
        confidence=int(data.get("confidence", 50)),
        source=data.get("source", "REST API"),
        description=data.get("description", ""),
        tags=data.get("tags", ""),
        created_by=current_user.username
    )
    db.session.add(ind)
    db.session.commit()

    # Index in Elasticsearch
    ElasticsearchService.index_indicator(ind)
    log_audit_event("IOC Modification", f"API created indicator '{value}'.")

    return jsonify({
        "status": "success",
        "message": "Indicator created successfully",
        "data": {
            "id": ind.id,
            "value": ind.value,
            "type": ind.type
        }
    }), 201

@api_bp.route("/api/v1/cases", methods=["GET"])
@login_required
def get_cases():
    """
    Lists active case portfolios.
    """
    cases = Case.query.all()
    data = []
    for c in cases:
        data.append({
            "id": c.id,
            "title": c.case_title,
            "priority": c.priority,
            "status": c.status,
            "assigned_officer": c.assigned_officer,
            "created_at": c.created_at.isoformat() if c.created_at else None
        })
    return jsonify({"status": "success", "data": data})

@api_bp.route("/api/v1/reports", methods=["GET"])
@login_required
def get_reports():
    """
    Lists generated intelligence report drafts.
    """
    reports = IntelReport.query.all()
    data = []
    for r in reports:
        data.append({
            "id": r.id,
            "title": r.report_title,
            "type": r.report_type,
            "status": r.status,
            "created_by": r.created_by,
            "created_at": r.created_at.isoformat() if r.created_at else None
        })
    return jsonify({"status": "success", "data": data})

@api_bp.route("/api/v1/feeds/import", methods=["POST"])
@login_required
def ingest_feed():
    """
    Trigger remote threat feed REST API URL synchronization.
    """
    data = request.get_json() or {}
    feed_name = data.get("feed_name", "").strip()
    url = data.get("feed_url", "").strip()

    if not feed_name or not url:
        return jsonify({"status": "error", "message": "feed_name and feed_url are required"}), 400

    try:
        count = FeedService.import_from_url(feed_name, url, creator=current_user.username)
        log_audit_event("Feed Import", f"API synchronized feed '{feed_name}' - imported {count} IOCs.")
        return jsonify({
            "status": "success",
            "message": f"Successfully synchronized feed. Ingested {count} indicators."
        })
    except Exception as e:
        return jsonify({"status": "error", "message": f"Feed ingestion sync failed: {str(e)}"}), 500
