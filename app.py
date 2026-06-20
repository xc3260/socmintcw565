from flask import Flask
from models import db, bcrypt, login_manager, User, TelegramMessage, ToolExecution, YouTubeAnalysis

# Import Blueprints
from routes.auth import auth_bp
from routes.dashboard import dashboard_bp
from routes.alerts import alerts_bp
from routes.cases import cases_bp
from routes.investigation import investigation_bp
from routes.analytics import analytics_bp
from routes.reports import reports_bp
from routes.admin import admin_bp
from routes.telegram import telegram_bp
from routes.osint import osint_bp
from routes.youtube import youtube_bp
from routes.indicators import indicators_bp
from routes.feeds import feeds_bp
from routes.api import api_bp

def create_app(config=None):
    app = Flask(__name__)
    import os
    import secrets
    import json
    from flask import session, request, abort
    
    # Platform Configuration Settings
    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "super-secret-key-1337-socmint")
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///database.db"
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    if config:
        app.config.update(config)

    # Enforce SQLite foreign key constraints
    from sqlalchemy.engine import Engine
    from sqlalchemy import event

    @event.listens_for(Engine, "connect")
    def set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    # Custom CSRF Middleware
    @app.before_request
    def handle_csrf():
        # Ensure we have a CSRF token in the session
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(32)
        
        # Check CSRF token on modifying request methods
        if request.method in ["POST", "PUT", "PATCH", "DELETE"]:
            # Skip validation if testing has disabled CSRF
            if app.config.get("TESTING") and not app.config.get("WTF_CSRF_ENABLED", True):
                return
            
            sent_token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or request.headers.get("X-CSRFToken")
            session_token = session.get("csrf_token")
            
            if not sent_token or not session_token or not secrets.compare_digest(sent_token, session_token):
                abort(400, description="CSRF token validation failed.")

    @app.context_processor
    def inject_csrf():
        return dict(csrf_token=lambda: session.get("csrf_token", ""))

    # Bind Extensions
    db.init_app(app)
    bcrypt.init_app(app)
    login_manager.init_app(app)

    # Register Route Blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(cases_bp)
    app.register_blueprint(investigation_bp)
    app.register_blueprint(analytics_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(telegram_bp)
    app.register_blueprint(osint_bp)
    app.register_blueprint(youtube_bp)
    app.register_blueprint(indicators_bp)
    app.register_blueprint(feeds_bp)
    app.register_blueprint(api_bp)

    app.jinja_env.filters['json_loads'] = json.loads
    app.jinja_env.filters['numberFormat'] = lambda v: f"{v:,}" if isinstance(v, (int, float)) else v

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))

    @app.context_processor
    def inject_notifications():
        from flask_login import current_user
        from models import Notification
        if current_user and current_user.is_authenticated:
            unread_notifs = Notification.query.filter_by(username=current_user.username, is_read=False).order_by(Notification.created_at.desc()).all()
            return {
                "unread_notifications": unread_notifs,
                "unread_notifications_count": len(unread_notifs)
            }
        return {
            "unread_notifications": [],
            "unread_notifications_count": 0
        }

    # Initialize SQL database tables
    with app.app_context():
        db.create_all()

        # Auto-seed database if empty
        from models import User
        try:
            if User.query.count() == 0:
                print("No users found. Running database seeding...")
                import subprocess
                import sys
                subprocess.run([sys.executable, "seed_data.py"], check=True)
                subprocess.run([sys.executable, "seed_cases.py"], check=True)
                print("Database auto-seeding completed.")
        except Exception as e:
            print(f"Error during auto-seeding: {e}")

        # Database migrations for CaseEvidence enhancements
        try:
            with db.engine.connect() as conn:
                conn.execute(db.text("SELECT evidence_type, tags, associated_entity, annotation FROM case_evidence LIMIT 1"))
        except Exception:
            try:
                with db.engine.connect() as conn:
                    conn.execute(db.text("ALTER TABLE case_evidence ADD COLUMN evidence_type VARCHAR(50) DEFAULT 'Link'"))
                    conn.execute(db.text("ALTER TABLE case_evidence ADD COLUMN tags VARCHAR(200) DEFAULT ''"))
                    conn.execute(db.text("ALTER TABLE case_evidence ADD COLUMN associated_entity VARCHAR(150) DEFAULT ''"))
                    conn.execute(db.text("ALTER TABLE case_evidence ADD COLUMN annotation TEXT DEFAULT ''"))
                    conn.commit()
            except Exception as e:
                print(f"Migration error: {e}")
        # Database migrations for CaseEvidence metadata_json column
        try:
            with db.engine.connect() as conn:
                conn.execute(db.text("SELECT metadata_json FROM case_evidence LIMIT 1"))
        except Exception:
            try:
                with db.engine.connect() as conn:
                    conn.execute(db.text("ALTER TABLE case_evidence ADD COLUMN metadata_json TEXT DEFAULT '{}'"))
                    conn.commit()
            except Exception as e:
                print(f"Migration error for metadata_json: {e}")
        # Database migration for Alert.telegram_message_id column
        try:
            with db.engine.connect() as conn:
                conn.execute(db.text("SELECT telegram_message_id FROM alerts LIMIT 1"))
        except Exception:
            try:
                with db.engine.connect() as conn:
                    conn.execute(db.text("ALTER TABLE alerts ADD COLUMN telegram_message_id INTEGER REFERENCES telegram_messages(id) ON DELETE SET NULL"))
                    conn.commit()
            except Exception as e:
                print(f"Migration error for telegram_message_id: {e}")
        # Migration: Reset assigned officers to NULL for all default demo cases on startup
        from models import Case
        demo_titles = [
            "Crypto Giveaway Investigation",
            "UPI Fraud Cluster",
            "Investment Scam Network",
            "Fake KYC Campaign"
        ]
        demo_cases = Case.query.filter(Case.case_title.in_(demo_titles)).all()
        if demo_cases:
            for c in demo_cases:
                c.assigned_officer = None
            db.session.commit()

    return app

app = create_app()

if __name__ == "__main__":
    app.run(debug=True)
