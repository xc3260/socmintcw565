from flask import request
from flask_login import current_user
from models import db, AuditLog
from datetime import datetime, timezone

def log_audit_event(event_type, description, username=None):
    """
    Creates and saves an audit log entry.
    Automatically captures active user name and client IP if context is available.
    """
    user = username
    if not user and current_user and current_user.is_authenticated:
        user = current_user.username

    ip_addr = None
    try:
        # Check if running inside active request context
        if request:
            ip_addr = request.remote_addr
    except RuntimeError:
        pass

    log = AuditLog(
        event_type=event_type,
        username=user or "system",
        description=description,
        ip_address=ip_addr,
        timestamp=datetime.now(timezone.utc).replace(tzinfo=None)
    )
    db.session.add(log)
    db.session.commit()
