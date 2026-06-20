from flask import Blueprint, render_template, request, redirect, url_for, flash
from flask_login import login_required, current_user
from services.telegram_service import TelegramService
from models import TelegramMessage

telegram_bp = Blueprint("telegram", __name__)

@telegram_bp.route("/telegram")
@login_required
def telegram_monitor():
    # Load raw intercepted messages
    messages = TelegramMessage.query.order_by(TelegramMessage.created_at.desc()).all()
    
    # Calculate stats
    total_messages = TelegramMessage.query.count()
    flagged_messages = TelegramMessage.query.filter_by(status="Flagged").count()
    clean_messages = total_messages - flagged_messages

    return render_template(
        "telegram.html",
        messages=messages,
        total_messages=total_messages,
        flagged_messages=flagged_messages,
        clean_messages=clean_messages,
        current_user=current_user
    )

@telegram_bp.route("/telegram/simulate", methods=["POST"])
@login_required
def simulate_message():
    username = request.form.get("username", "@anonymous_user")
    user_id = request.form.get("user_id", "550193810")
    message_body = request.form.get("message_body")

    if message_body:
        msg, alert_created = TelegramService.ingest_message(
            username=username,
            user_id=user_id,
            message_body=message_body
        )
        
        if alert_created:
            flash(
                f"Alert Generated! Message from {username} triggered AI category '{msg.category}' (Risk: {msg.risk_score}%). Check Alerts Center.",
                "danger"
            )
        else:
            flash(f"Message processed. AI scored threat factor: {msg.risk_score}%.", "success")
    else:
        flash("Message body cannot be blank.", "warning")

    return redirect(url_for("telegram.telegram_monitor"))
