from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, UserMixin

# Global Extensions Instantiation
db = SQLAlchemy()
bcrypt = Bcrypt()
login_manager = LoginManager()
login_manager.login_view = "auth.login"

class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), default="officer")  # admin, officer

    # Relationships
    alerts = db.relationship("Alert", backref="officer", lazy=True, foreign_keys="Alert.assigned_to", passive_deletes=True)
    cases = db.relationship("Case", backref="officer", lazy=True, foreign_keys="Case.assigned_officer", passive_deletes=True)
    investigations = db.relationship("Investigation", backref="officer", lazy=True, foreign_keys="Investigation.assigned_officer", passive_deletes=True)
    notifications = db.relationship("Notification", backref="user", lazy=True, foreign_keys="Notification.username", passive_deletes=True)

class Alert(db.Model):
    __tablename__ = "alerts"

    id = db.Column(db.Integer, primary_key=True)
    platform = db.Column(db.String(50))  # e.g., Telegram, Twitter, WhatsApp
    username = db.Column(db.String(100))
    alert_type = db.Column(db.String(100))  # e.g., Crypto Scam, Phishing
    severity = db.Column(db.String(20))  # Low, Medium, High, Critical
    status = db.Column(db.String(30), default="New")  # New, Assigned, Investigating, Escalated, Converted To Case, Closed
    assigned_to = db.Column(db.String(50), db.ForeignKey("users.username", ondelete="SET NULL"), nullable=True)
    timestamp = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))
    
    risk_score = db.Column(db.Integer, default=0)
    explanation = db.Column(db.Text, nullable=True)
    raw_message = db.Column(db.Text, nullable=True)
    telegram_message_id = db.Column(db.Integer, db.ForeignKey("telegram_messages.id", ondelete="SET NULL"), nullable=True)
    
    # Relationships
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id"), nullable=True)
    reports = db.relationship("IntelReport", backref="alert", lazy=True)
    telegram_message = db.relationship("TelegramMessage", foreign_keys=[telegram_message_id])

class Case(db.Model):
    __tablename__ = "cases"

    id = db.Column(db.Integer, primary_key=True)
    case_title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=True)
    priority = db.Column(db.String(20), default="Medium")  # Low, Medium, High, Critical
    status = db.Column(db.String(50), default="Open")  # Open, Assigned, Investigating, Awaiting Review, Closed
    assigned_officer = db.Column(db.String(50), db.ForeignKey("users.username", ondelete="SET NULL"), nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))
    closed_at = db.Column(db.DateTime, nullable=True)

    # Relationships
    alerts = db.relationship("Alert", backref="case", lazy=True)
    notes = db.relationship("CaseNote", backref="case", lazy="dynamic", cascade="all, delete-orphan")
    evidence = db.relationship("CaseEvidence", backref="case", lazy=True, cascade="all, delete-orphan")
    reports = db.relationship("IntelReport", backref="case", lazy=True)
    investigations = db.relationship("Investigation", backref="case", lazy=True)

class CaseNote(db.Model):
    __tablename__ = "case_notes"

    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id"), nullable=False)
    author = db.Column(db.String(100), nullable=False)
    note_text = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))

class CaseEvidence(db.Model):
    __tablename__ = "case_evidence"

    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id"), nullable=False)
    title = db.Column(db.String(150), nullable=False)
    description = db.Column(db.Text, nullable=True)  # URL or data details
    added_by = db.Column(db.String(100), nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))
    
    # Forensic Evidence enhancements
    evidence_type = db.Column(db.String(50), default="Link")  # Screenshot, Text Snippet, Link, Document
    tags = db.Column(db.String(200), default="")  # comma-separated tags
    associated_entity = db.Column(db.String(150), default="")  # associated threat indicator value
    annotation = db.Column(db.Text, default="")  # annotations or notes
    metadata_json = db.Column(db.Text, nullable=True, default="{}")

class Investigation(db.Model):
    __tablename__ = "investigations"

    id = db.Column(db.Integer, primary_key=True)
    target = db.Column(db.String(150), nullable=False)
    target_type = db.Column(db.String(50), nullable=False)  # Username, Email, Domain, Social Media
    results_json = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(30), default="Pending")  # Pending, Active, Completed
    priority = db.Column(db.String(20), default="Medium")  # Low, Medium, High, Critical
    assigned_officer = db.Column(db.String(50), db.ForeignKey("users.username", ondelete="SET NULL"), nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))

    # Relationships
    alert_id = db.Column(db.Integer, db.ForeignKey("alerts.id"), nullable=True)
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id"), nullable=True)
    reports = db.relationship("IntelReport", backref="investigation", lazy=True)
    
    # Direct reference to alert
    alert = db.relationship("Alert", foreign_keys=[alert_id])

class IntelReport(db.Model):
    __tablename__ = "intel_reports"

    id = db.Column(db.Integer, primary_key=True)
    report_title = db.Column(db.String(250), nullable=False)
    report_type = db.Column(db.String(100), nullable=False)  # e.g., Case Briefing, OSINT Profile
    status = db.Column(db.String(30), default="Draft")  # Draft, Submitted, Approved

    # Links
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id"), nullable=True)
    alert_id = db.Column(db.Integer, db.ForeignKey("alerts.id"), nullable=True)
    investigation_id = db.Column(db.Integer, db.ForeignKey("investigations.id"), nullable=True)

    # Report Sections
    executive_summary = db.Column(db.Text, nullable=True)
    findings = db.Column(db.Text, nullable=True)
    risk_assessment = db.Column(db.Text, nullable=True)
    recommendations = db.Column(db.Text, nullable=True)
    analyst_notes = db.Column(db.Text, nullable=True)

    created_by = db.Column(db.String(100), nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))

class TimelineEntry(db.Model):
    __tablename__ = "timeline_entries"

    id = db.Column(db.Integer, primary_key=True)
    object_type = db.Column(db.String(50), nullable=False)  # alert, case, investigation, report
    object_id = db.Column(db.Integer, nullable=False)
    activity_type = db.Column(db.String(100), nullable=False)  # Alert Created, Case Created, etc.
    description = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))
    operator = db.Column(db.String(100), nullable=False)

class Notification(db.Model):
    __tablename__ = "notifications"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), db.ForeignKey("users.username", ondelete="CASCADE"), nullable=False)
    message = db.Column(db.Text, nullable=False)
    is_read = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))
    notification_type = db.Column(db.String(50), nullable=False)

class MonitoredEntity(db.Model):
    __tablename__ = "monitored_entities"

    id = db.Column(db.Integer, primary_key=True)
    target = db.Column(db.String(150), nullable=False)
    target_type = db.Column(db.String(50), nullable=False)  # Username, Email, Phone, Domain, Wallet, UPI, etc.
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))
    status = db.Column(db.String(30), default="Active")  # Active, Alerted
    last_checked = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))
    created_by = db.Column(db.String(50), db.ForeignKey("users.username", ondelete="CASCADE"), nullable=False)

class TelegramMessage(db.Model):
    __tablename__ = "telegram_messages"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), nullable=False)
    user_id = db.Column(db.String(50), nullable=False)
    message_body = db.Column(db.Text, nullable=False)
    category = db.Column(db.String(100), default="Clean")  # e.g., Investment Scam, Phishing, Financial Fraud, Clean
    risk_score = db.Column(db.Integer, default=0)
    explanation = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(20), default="Clean")  # Clean, Flagged
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))

class ToolExecution(db.Model):
    __tablename__ = "tool_executions"

    id = db.Column(db.Integer, primary_key=True)
    tool_name = db.Column(db.String(50), nullable=False)
    query = db.Column(db.String(255), nullable=False)
    executed_by = db.Column(db.String(50), db.ForeignKey("users.username", ondelete="SET NULL"), nullable=True)
    status = db.Column(db.String(20), default="Pending")  # Pending, Completed, Failed
    execution_time = db.Column(db.Float, default=0.0)  # in seconds
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))
    result_summary = db.Column(db.Text, nullable=True)
    raw_output = db.Column(db.Text, nullable=True)

    # Contextual links
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id", ondelete="SET NULL"), nullable=True)
    alert_id = db.Column(db.Integer, db.ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True)

    # Relationships
    case = db.relationship("Case", backref="tool_executions", lazy=True)
    alert = db.relationship("Alert", backref="tool_executions", lazy=True)


class YouTubeAnalysis(db.Model):
    __tablename__ = "youtube_analyses"

    id = db.Column(db.Integer, primary_key=True)
    investigator = db.Column(db.String(50), db.ForeignKey("users.username", ondelete="SET NULL"), nullable=True)
    query = db.Column(db.String(255), nullable=False)
    analysis_type = db.Column(db.String(20), nullable=False)  # video, channel
    timestamp = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))
    
    raw_metadata = db.Column(db.Text, nullable=True)  # JSON blob
    parsed_metadata = db.Column(db.Text, nullable=True)  # JSON blob
    summary = db.Column(db.Text, nullable=True)
    analyst_notes = db.Column(db.Text, nullable=True)

    # Contextual links
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id", ondelete="SET NULL"), nullable=True)
    alert_id = db.Column(db.Integer, db.ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True)

    # Relationships
    case = db.relationship("Case", backref="youtube_analyses", lazy=True)
    alert = db.relationship("Alert", backref="youtube_analyses", lazy=True)
    investigator_user = db.relationship("User", foreign_keys=[investigator])


class Indicator(db.Model):
    __tablename__ = "indicators"

    id = db.Column(db.Integer, primary_key=True)
    value = db.Column(db.String(255), unique=True, nullable=False, index=True)
    type = db.Column(db.String(50), nullable=False)  # IPv4, IPv6, Domain, URL, Email, Username, Hash, Wallet, CVE, Filename
    severity = db.Column(db.String(20), default="Medium")  # Low, Medium, High, Critical
    confidence = db.Column(db.Integer, default=50)  # 0 to 100
    source = db.Column(db.String(100), nullable=True)
    description = db.Column(db.Text, nullable=True)
    tags = db.Column(db.String(200), default="")  # Comma-separated tags
    first_seen = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))
    last_seen = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None), onupdate=lambda: datetime.now(timezone.utc).replace(tzinfo=None))
    created_by = db.Column(db.String(50), db.ForeignKey("users.username", ondelete="SET NULL"), nullable=True)
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id", ondelete="SET NULL"), nullable=True)

    # Relationships
    case = db.relationship("Case", backref="indicators", lazy=True)
    creator = db.relationship("User", foreign_keys=[created_by])


class ThreatFeed(db.Model):
    __tablename__ = "threat_feeds"

    id = db.Column(db.Integer, primary_key=True)
    feed_name = db.Column(db.String(100), nullable=False)
    feed_url = db.Column(db.String(255), nullable=True)  # Optional if uploading a file
    feed_type = db.Column(db.String(50), default="JSON")  # JSON, CSV, API
    status = db.Column(db.String(30), default="Active")  # Active, Inactive, Failed
    last_synchronized = db.Column(db.DateTime, nullable=True)
    count_imported = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    event_type = db.Column(db.String(50), nullable=False)  # Login, Logout, Report Generation, IOC Modification, Feed Import, Admin Action
    username = db.Column(db.String(50), nullable=True)
    description = db.Column(db.Text, nullable=False)
    ip_address = db.Column(db.String(45), nullable=True)
    timestamp = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))