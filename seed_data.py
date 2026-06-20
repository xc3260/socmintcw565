from app import app, bcrypt
from models import db, User, Alert, Case 

with app.app_context():

    # Create Admin
    admin = User.query.filter_by(username="tanmay").first()

    if not admin:
        admin = User(
            username="tanmay",
            password_hash=bcrypt.generate_password_hash(
                "tanmay"
            ).decode("utf-8"),
            role="admin"
        )

        db.session.add(admin)

    # Create Officers
    officers = [
        ("raj", "officer"),
        ("ananya", "officer"),
        ("aman", "officer"),
        ("priya", "officer")
    ]

    for username, role in officers:

        existing = User.query.filter_by(
            username=username
        ).first()

        if not existing:

            user = User(
                username=username,
                password_hash=bcrypt.generate_password_hash(
                    "password123"
                ).decode("utf-8"),
                role=role
            )

            db.session.add(user)

    # Create Demo Alerts
    if Alert.query.count() == 0:

        alerts = [

            Alert(
                platform="Telegram",
                username="@crypto_giveaway",
                alert_type="Crypto Scam",
                severity="Critical",
                status="Open",
                assigned_to="raj"
            ),

            Alert(
                platform="Telegram",
                username="@loan_support",
                alert_type="Loan Fraud",
                severity="High",
                status="Investigating",
                assigned_to="ananya"
            ),

            Alert(
                platform="Telegram",
                username="@upi_helpdesk",
                alert_type="UPI Scam",
                severity="Critical",
                status="Investigating",
                assigned_to="aman"
            ),

            Alert(
                platform="Telegram",
                username="@investment_expert",
                alert_type="Investment Fraud",
                severity="High",
                status="Open",
                assigned_to="priya"
            )

        ]

        db.session.add_all(alerts)

    # Create Demo Telegram Messages (seeded through the classifier pipeline)
    from models import TelegramMessage
    if TelegramMessage.query.count() == 0:
        from services.telegram_service import TelegramService

        demo_messages = [
            ("@crypto_double_bot", "891028310",
             "CONGRATULATIONS! You won 0.5 BTC. Deposit 0.05 BTC immediately to verify your wallet and withdraw your guaranteed double returns!"),
            ("@meta_helpdesk_support", "720193810",
             "System Notification: Your account password has been compromised. Verify your identity immediately or face locking. Click here: http://link-verify.net/credentials"),
            ("@loan_agent_aman", "521938102",
             "Instant UPI loans approval within 5 minutes. No interest rate! Validate your bank account details or make a GPay/PhonePe transfer to lock rate."),
            ("@standard_user", "330192831",
             "Hey raj, are we meeting at the cyber awareness coursework demonstration tomorrow? Let me know."),
        ]

        for username, user_id, message_body in demo_messages:
            TelegramService.ingest_message(
                username=username,
                user_id=user_id,
                message_body=message_body
            )

    db.session.commit()

    print("SOCMINT Demo Data Created")
    print("Admin Username: tanmay")
    print("Admin Password: tanmay")