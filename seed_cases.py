from app import app
from models import db, Case, Alert, TimelineEntry

with app.app_context():

    if Case.query.count() == 0:

        c1 = Case(
            case_title="Crypto Giveaway Investigation",
            assigned_officer=None,
            priority="Critical",
            status="Open",
            description="Investigation into Telegram crypto giveaway scam."
        )

        c2 = Case(
            case_title="UPI Fraud Cluster",
            assigned_officer=None,
            priority="High",
            status="Investigating",
            description="Multiple UPI scam complaints linked together."
        )

        c3 = Case(
            case_title="Investment Scam Network",
            assigned_officer=None,
            priority="Critical",
            status="Open",
            description="Fake investment channels promising guaranteed returns."
        )

        c4 = Case(
            case_title="Fake KYC Campaign",
            assigned_officer=None,
            priority="Medium",
            status="Investigating",
            description="Mass phishing campaign targeting bank customers."
        )

        db.session.add_all([c1, c2, c3, c4])
        db.session.flush()

        # Link matching alerts
        a1 = Alert.query.get(1)
        if a1:
            a1.case_id = c1.id
            a1.status = "Escalated"
            
        a2 = Alert.query.get(2)
        if a2:
            a2.case_id = c2.id
            a2.status = "Escalated"
            
        a3 = Alert.query.get(3)
        if a3:
            a3.case_id = c3.id
            a3.status = "Escalated"
            
        a4 = Alert.query.get(4)
        if a4:
            a4.case_id = c4.id
            a4.status = "Escalated"

        # Log case timelines
        db.session.add(TimelineEntry(object_type="case", object_id=c1.id, activity_type="Case Created", description="Case Escalated from Alert #1.", operator="system"))
        db.session.add(TimelineEntry(object_type="case", object_id=c2.id, activity_type="Case Created", description="Case Escalated from Alert #2.", operator="system"))
        db.session.add(TimelineEntry(object_type="case", object_id=c3.id, activity_type="Case Created", description="Case Escalated from Alert #3.", operator="system"))
        db.session.add(TimelineEntry(object_type="case", object_id=c4.id, activity_type="Case Created", description="Case Escalated from Alert #4.", operator="system"))

        db.session.commit()
        print("Demo cases and timelines added.")

    else:
        print("Cases already exist.")