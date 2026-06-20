from flask import Blueprint, render_template, request, redirect, url_for, flash
from flask_login import login_required, current_user
from models import db, ThreatFeed
from services.feed_service import FeedService
from utils.audit import log_audit_event
from datetime import datetime, timezone

feeds_bp = Blueprint("feeds", __name__)

@feeds_bp.route("/feeds")
@login_required
def list_feeds():
    active_feeds = ThreatFeed.query.order_by(ThreatFeed.created_at.desc()).all()
    return render_template(
        "feeds.html",
        feeds=active_feeds,
        current_user=current_user
    )

@feeds_bp.route("/feeds/import/file", methods=["POST"])
@login_required
def import_file():
    feed_name = request.form.get("feed_name", "Uploaded Threat Intelligence").strip()
    file = request.files.get("feed_file")
    
    if not file or not file.filename:
        flash("Please upload a CSV or JSON file.", "danger")
        return redirect(url_for("feeds.list_feeds"))

    filename = file.filename.lower()
    content = file.read().decode("utf-8", errors="ignore")

    try:
        if filename.endswith(".json"):
            count = FeedService.import_from_json(feed_name, content, creator=current_user.username)
            feed_type = "JSON"
        elif filename.endswith(".csv"):
            count = FeedService.import_from_csv(feed_name, content, creator=current_user.username)
            feed_type = "CSV"
        else:
            flash("Unsupported file format. Please upload .csv or .json.", "danger")
            return redirect(url_for("feeds.list_feeds"))

        # Save feed record
        feed = ThreatFeed(
            feed_name=feed_name,
            feed_url="Uploaded File: " + file.filename,
            feed_type=feed_type,
            status="Active",
            last_synchronized=datetime.now(timezone.utc).replace(tzinfo=None),
            count_imported=count
        )
        db.session.add(feed)
        db.session.commit()

        # Audit Log
        log_audit_event("Feed Import", f"Imported {count} indicators from file '{file.filename}'.")

        flash(f"Successfully imported {count} threat indicators.", "success")
    except Exception as e:
        flash(f"Failed to parse and import threat feed file: {str(e)}", "danger")
        
    return redirect(url_for("feeds.list_feeds"))

@feeds_bp.route("/feeds/import/url", methods=["POST"])
@login_required
def import_url():
    feed_name = request.form.get("feed_name", "").strip()
    url = request.form.get("feed_url", "").strip()

    if not feed_name or not url:
        flash("Feed name and URL endpoint are required.", "danger")
        return redirect(url_for("feeds.list_feeds"))

    try:
        count = FeedService.import_from_url(feed_name, url, creator=current_user.username)
        log_audit_event("Feed Import", f"Synchronized remote feed API '{feed_name}' - {count} records imported.")
        flash(f"Threat feed '{feed_name}' synchronized. Imported {count} indicators.", "success")
    except Exception as e:
        flash(f"Failed to fetch or import remote REST feed: {str(e)}", "danger")

    return redirect(url_for("feeds.list_feeds"))

@feeds_bp.route("/feeds/sync/<int:feed_id>", methods=["POST"])
@login_required
def sync_feed(feed_id):
    feed = db.get_or_404(ThreatFeed, feed_id)
    if not feed.feed_url or feed.feed_url.startswith("Uploaded File"):
        flash("Uploaded files cannot be synchronized dynamically.", "warning")
        return redirect(url_for("feeds.list_feeds"))

    try:
        count = FeedService.import_from_url(feed.feed_name, feed.feed_url, creator=current_user.username)
        log_audit_event("Feed Import", f"Re-synchronized threat feed '{feed.feed_name}'.")
        flash(f"Feed '{feed.feed_name}' synced successfully. Ingested {count} records.", "success")
    except Exception as e:
        flash(f"Sync failed for feed url {feed.feed_url}: {str(e)}", "danger")

    return redirect(url_for("feeds.list_feeds"))
