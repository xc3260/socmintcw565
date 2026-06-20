import unittest
from app import create_app
from models import db, User, Alert, Case, CaseNote, CaseEvidence, Investigation, IntelReport, TimelineEntry, Notification, MonitoredEntity, ToolExecution, YouTubeAnalysis, Indicator, ThreatFeed, AuditLog
import os

class SocmintAppTestCase(unittest.TestCase):
    def setUp(self):
        # Create a test application instance
        self.app = create_app({
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": "sqlite:///test_database.db",
            "WTF_CSRF_ENABLED": False
        })
        
        # Create a test client
        self.client = self.app.test_client()
        
        # Create test database tables and push app context
        self.app_context = self.app.app_context()
        self.app_context.push()
        
        # Re-initialize/create all tables on the test database
        db.drop_all()
        db.create_all()
        
        # Seed a test admin and a test officer
        from models import bcrypt
        self.admin_password = "adminpassword123"
        self.admin_user = User(
            username="testadmin",
            password_hash=bcrypt.generate_password_hash(self.admin_password).decode("utf-8"),
            role="admin"
        )
        self.officer_password = "officerpassword123"
        self.officer_user = User(
            username="testofficer",
            password_hash=bcrypt.generate_password_hash(self.officer_password).decode("utf-8"),
            role="officer"
        )
        db.session.add_all([self.admin_user, self.officer_user])
        db.session.commit()

        # Mock YouTube network fetches to return None so tests consistently use local mocks
        from services.youtube_service import YouTubeService
        self.original_fetch_video = YouTubeService._fetch_real_video_metadata
        self.original_fetch_channel = YouTubeService._fetch_real_channel_metadata
        YouTubeService._fetch_real_video_metadata = staticmethod(lambda video_id: None)
        YouTubeService._fetch_real_channel_metadata = staticmethod(lambda channel_val, channel_type: None)

    def tearDown(self):
        # Restore YouTube network mocks
        from services.youtube_service import YouTubeService
        YouTubeService._fetch_real_video_metadata = self.original_fetch_video
        YouTubeService._fetch_real_channel_metadata = self.original_fetch_channel

        # Clean up database session and drop all tables
        db.session.remove()
        db.drop_all()
        self.app_context.pop()
        
        # Remove the temporary test database file
        instance_path = os.path.join(self.app.instance_path, "test_database.db")
        if os.path.exists(instance_path):
            try:
                os.remove(instance_path)
            except Exception:
                pass

        # Clean up uploaded test files
        upload_dir = os.path.join(self.app.root_path, "static", "uploads")
        if os.path.exists(upload_dir):
            import shutil
            try:
                shutil.rmtree(upload_dir)
            except Exception:
                pass

    def login(self, username, password):
        return self.client.post(
            "/login",
            data={"username": username, "password": password},
            follow_redirects=True
        )

    def logout(self):
        return self.client.get("/logout", follow_redirects=True)

    def test_root_redirect_to_login(self):
        """Test that root URL redirects to the login page."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/login"))

    def test_login_page_loads(self):
        """Test that the login page loads successfully."""
        response = self.client.get("/login")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Login", response.data)

    def test_invalid_login(self):
        """Test login failure with incorrect credentials."""
        response = self.login("testadmin", "wrongpassword")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Invalid username or password", response.data)

    def test_valid_login(self):
        """Test login success with correct credentials."""
        response = self.login("testadmin", self.admin_password)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Dashboard", response.data)

    def test_dashboard_requires_login(self):
        """Test that accessing the dashboard requires authentication."""
        response = self.client.get("/dashboard", follow_redirects=True)
        self.assertIn(b"Login", response.data)

    def test_alert_lifecycle(self):
        """Test full alert flow: create, assign, escalate, and close alerts."""
        # Log in as admin
        self.login("testadmin", self.admin_password)

        # 1. Create alert
        response = self.client.post(
            "/alert/create",
            data={
                "platform": "Telegram",
                "username": "@test_scammer",
                "alert_type": "Crypto Fraud",
                "severity": "High",
                "raw_message": "Crypto giveaway scam message"
            },
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"logged successfully", response.data)
        
        # Verify it exists in DB
        alert = Alert.query.filter_by(username="@test_scammer").first()
        self.assertIsNotNone(alert)
        self.assertEqual(alert.platform, "Telegram")
        self.assertEqual(alert.severity, "High")

        # 2. Assign alert to officer
        response = self.client.post(
            f"/alert/{alert.id}/assign",
            data={"assigned_to": "testofficer"},
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(alert.assigned_to, "testofficer")
        self.assertEqual(alert.status, "Assigned")

        # 3. Escalate alert
        response = self.client.post(
            f"/alert/{alert.id}/escalate",
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(alert.status, "Escalated")
        self.assertEqual(alert.severity, "Critical")

        # 4. Close alert
        response = self.client.post(
            f"/alert/{alert.id}/close",
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(alert.status, "Closed")

    def test_case_lifecycle(self):
        """Test case creation, update, claiming, note addition, evidence attachment, and closure."""
        # 1. Admin creates Case
        self.login("testadmin", self.admin_password)
        response = self.client.post(
            "/case/create",
            data={
                "case_title": "Operation TestScan",
                "description": "Integration testing flow case file description.",
                "priority": "High",
                "assigned_officer": ""
            },
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        case = Case.query.filter_by(case_title="Operation TestScan").first()
        self.assertIsNotNone(case)
        self.assertEqual(case.priority, "High")
        self.assertIsNone(case.assigned_officer)

        # Log out admin
        self.logout()

        # 2. Officer claims Case
        self.login("testofficer", self.officer_password)
        response = self.client.post(
            f"/case/{case.id}/claim",
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(case.assigned_officer, "testofficer")
        self.assertEqual(case.status, "Assigned")

        # 3. Add analyst note
        response = self.client.post(
            f"/case/{case.id}/add-note",
            data={"note_text": "First test case note entry."},
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        note = CaseNote.query.filter_by(case_id=case.id).first()
        self.assertIsNotNone(note)
        self.assertEqual(note.note_text, "First test case note entry.")

        # 4. Attach evidence
        response = self.client.post(
            f"/case/{case.id}/add-evidence",
            data={
                "title": "Evidence Artifact 1",
                "description": "https://example.com/test_evidence"
            },
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        evidence = CaseEvidence.query.filter_by(case_id=case.id).first()
        self.assertIsNotNone(evidence)
        self.assertEqual(evidence.title, "Evidence Artifact 1")

        # Log out officer
        self.logout()

        # 5. Admin resolves and closes case
        self.login("testadmin", self.admin_password)
        response = self.client.post(
            f"/case/{case.id}/close",
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(case.status, "Closed")
        self.assertIsNotNone(case.closed_at)

    def test_osint_workspace(self):
        """Test launching OSINT scanner nodes."""
        self.login("testofficer", self.officer_password)

        case = Case(
            case_title="Officer Scan Case",
            description="Details of case.",
            priority="High",
            assigned_officer="testofficer"
        )
        db.session.add(case)
        db.session.commit()

        response = self.client.post(
            "/investigation/create",
            data={
                "target": "target_username",
                "target_type": "Username",
                "priority": "High",
                "assigned_officer": "testofficer",
                "alert_id": "",
                "case_id": str(case.id)
            },
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        
        inv = Investigation.query.filter_by(target="target_username").first()
        self.assertIsNotNone(inv)
        self.assertEqual(inv.target_type, "Username")
        self.assertEqual(inv.status, "Pending")

        # Officer updates status to Completed (which generates mock findings)
        response = self.client.post(
            f"/investigation/{inv.id}/update-status",
            data={
                "status": "Completed",
                "priority": "High",
                "assigned_officer": "testofficer"
            },
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(inv.status, "Completed")
        self.assertIn("SHERLOCK PROFILE SEARCH ENGINE OUTPUT", inv.results_json)

    def test_intel_briefing_reports(self):
        """Test report compilation, submission, and approval."""
        self.login("testofficer", self.officer_password)

        # 1. Compile report draft
        response = self.client.post(
            "/report/create",
            data={
                "title": "Briefing Report Test",
                "report_type": "Case Briefing",
                "case_id": "",
                "alert_id": "",
                "investigation_id": "",
                "executive_summary": "Test Summary",
                "findings": "Test Findings",
                "risk_assessment": "Medium Risk",
                "recommendations": "No action needed",
                "analyst_notes": "None"
            },
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        report = IntelReport.query.filter_by(report_title="Briefing Report Test").first()
        self.assertIsNotNone(report)
        self.assertEqual(report.status, "Draft")

        # 2. Submit report
        response = self.client.post(
            f"/report/{report.id}/submit",
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(report.status, "Submitted")

        # Log out officer
        self.logout()

        # 3. Admin approves report
        self.login("testadmin", self.admin_password)
        response = self.client.post(
            f"/report/{report.id}/approve",
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(report.status, "Approved")

    def test_admin_user_management(self):
        """Test admin panel actions: create and delete user accounts."""
        self.login("testadmin", self.admin_password)

        # 1. Create a new officer account
        response = self.client.post(
            "/create-user",
            data={
                "username": "newofficer",
                "password": "Password123!",
                "role": "officer"
            },
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"created successfully", response.data)
        
        new_user = User.query.filter_by(username="newofficer").first()
        self.assertIsNotNone(new_user)
        self.assertEqual(new_user.role, "officer")

        # 2. Delete the created officer account
        response = self.client.get(
            f"/delete-user/{new_user.id}",
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"User account deleted", response.data)
        
        deleted_user = User.query.filter_by(username="newofficer").first()
        self.assertIsNone(deleted_user)

    def test_pages_load_successfully(self):
        """Ensure core pages (Analytics, Audits, Admin Panel) load successfully when logged in."""
        self.login("testadmin", self.admin_password)

        for page in ["/dashboard", "/alerts", "/cases", "/investigation", "/analytics", "/reports", "/performance", "/admin"]:
            response = self.client.get(page)
            self.assertEqual(response.status_code, 200, f"Page {page} failed to load with 200 OK")

    def test_csrf_protection(self):
        """Test that POST requests fail with 400 Bad Request when CSRF is enabled but token is missing."""
        # Enable CSRF protection for testing
        self.app.config["WTF_CSRF_ENABLED"] = True
        
        self.login("testadmin", self.admin_password)
        
        # Attempt to create alert without token
        response = self.client.post(
            "/alert/create",
            data={
                "platform": "Telegram",
                "username": "@scammer",
                "alert_type": "Crypto Fraud",
                "severity": "High",
                "raw_message": "Scam text"
            }
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"CSRF token validation failed", response.data)
        
        # Restore configuration
        self.app.config["WTF_CSRF_ENABLED"] = False

    def test_officer_investigation_idor_protection(self):
        """Test that standard officers cannot assign investigations to others or link unassigned resources."""
        self.login("testofficer", self.officer_password)
        
        # Create Case assigned to testofficer
        case = Case(
            case_title="Officer IDOR Case",
            description="Details.",
            priority="High",
            assigned_officer="testofficer"
        )
        db.session.add(case)
        db.session.commit()
        
        # Attempt to create investigation and assign it to testadmin
        response = self.client.post(
            "/investigation/create",
            data={
                "target": "target_user",
                "target_type": "Username",
                "priority": "High",
                "assigned_officer": "testadmin",
                "alert_id": "",
                "case_id": str(case.id)
            },
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        
        # The investigation should be forced to be assigned to testofficer
        from models import Investigation
        inv = Investigation.query.filter_by(target="target_user").first()
        self.assertIsNotNone(inv)
        self.assertEqual(inv.assigned_officer, "testofficer")

    def test_officer_report_idor_protection(self):
        """Test that standard officers cannot link reports to cases/alerts/investigations assigned to others."""
        # 1. Create a case assigned to testadmin
        self.login("testadmin", self.admin_password)
        self.client.post(
            "/case/create",
            data={
                "case_title": "Admin Case",
                "description": "Admin case details",
                "priority": "High",
                "assigned_officer": "testadmin"
            }
        )
        case = Case.query.filter_by(case_title="Admin Case").first()
        self.logout()
        
        # 2. Log in as officer and attempt to create report linked to Admin Case
        self.login("testofficer", self.officer_password)
        response = self.client.post(
            "/report/create",
            data={
                "title": "Officer Unauthorized Report",
                "report_type": "Case Briefing",
                "case_id": str(case.id),
                "alert_id": "",
                "investigation_id": "",
                "executive_summary": "Summary",
                "findings": "Findings"
            },
            follow_redirects=True
        )
        # Should redirect back with flash message and NOT create the report
        self.assertIn(b"You cannot link this report to a case assigned to someone else", response.data)
        
        report = IntelReport.query.filter_by(report_title="Officer Unauthorized Report").first()
        self.assertIsNone(report)

    def test_indicator_extraction(self):
        """Test parsing of forensic indicators from case description, notes, and evidence."""
        # 1. Indicator regex verification
        from utils.indicators import extract_indicators
        sample_text = "Suspect email is cyber_scam@protonmail.com, UPI ID is fraudster@ybl, " \
                      "BTC wallet is 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa, ETH wallet is 0x71C7656EC7ab88b098defB751B7401B5f6d8976F, " \
                      "phone is +919876543210, website is http://scam-threat.xyz, hashtag #cybercrime, handle @threat_actor"
        indicators = extract_indicators(sample_text)
        
        types = [ind["type"] for ind in indicators]
        values = [ind["value"] for ind in indicators]
        
        self.assertIn("Email", types)
        self.assertIn("cyber_scam@protonmail.com", values)
        self.assertIn("UPI ID", types)
        self.assertIn("fraudster@ybl", values)
        self.assertTrue(any("Crypto Wallet" in t for t in types))
        self.assertIn("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", values)
        self.assertIn("0x71C7656EC7ab88b098defB751B7401B5f6d8976F", values)
        self.assertTrue(any("Phone" in t for t in types))
        self.assertIn("+919876543210", values)
        self.assertIn("Domain", types)
        self.assertIn("scam-threat.xyz", values)
        self.assertIn("Hashtag", types)
        self.assertIn("#cybercrime", values)
        self.assertTrue(any("Handle" in t or "Username" in t for t in types))
        self.assertIn("@threat_actor", values)

    def test_risk_scoring(self):
        """Test smart risk engine point accumulation and explanation logs."""
        self.login("testadmin", self.admin_password)
        
        # Create Case
        case = Case(
            case_title="High Risk Case",
            description="BTC wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa linked.",
            priority="High"
        )
        db.session.add(case)
        db.session.commit()
        
        # Calculate risk score
        from utils.risk_scoring import calculate_case_risk
        score, signals = calculate_case_risk(case)
        
        self.assertGreater(score, 0)
        self.assertTrue(any("Priority Level is designated 'High'" in s for s in signals))
        self.assertTrue(any("cryptocurrency wallet footprint" in s for s in signals))

    def test_duplicate_case_detection(self):
        """Test that the duplicate case detection system identifies cases sharing same indicators."""
        self.login("testadmin", self.admin_password)
        
        # Case 1
        case1 = Case(case_title="Case One", description="Threat actor email is badguy@threat.com", priority="Medium")
        # Case 2
        case2 = Case(case_title="Case Two", description="Report of suspicious activity from badguy@threat.com", priority="Low")
        db.session.add_all([case1, case2])
        db.session.commit()
        
        # Retrieve Case 1 details endpoint
        response = self.client.get(f"/case/{case1.id}")
        self.assertEqual(response.status_code, 200)
        # Should flag Case Two as related in HTML
        self.assertIn(b"Related / Duplicate Cases", response.data)
        self.assertIn(f"Case #{case2.id}".encode(), response.data)

    def test_global_search_endpoint(self):
        """Test global search with text query and forensic indicators."""
        self.login("testadmin", self.admin_password)
        
        # Create Case & Alert with common email indicator
        case = Case(case_title="Operation SearchTest", description="Target: admin_scammer@mail.com", priority="Medium")
        alert = Alert(platform="Telegram", username="admin_scammer@mail.com", alert_type="Fraud", severity="High", raw_message="alert message")
        db.session.add_all([case, alert])
        db.session.commit()
        
        response = self.client.get("/search?query=admin_scammer@mail.com")
        self.assertEqual(response.status_code, 200)
        # Verify both appear in results
        self.assertIn(b"Global Entity Search", response.data)
        self.assertIn(b"admin_scammer@mail.com", response.data)
        self.assertIn(b"Operation SearchTest", response.data)

    def test_watchlist_lifecycle(self):
        """Test adding, listing, and simulating alerts on watched entities."""
        self.login("testadmin", self.admin_password)
        
        # 1. Add watched entity
        response = self.client.post(
            "/watchlist/toggle",
            data={"target": "@monitored_user", "target_type": "Username"},
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Now monitoring target: @monitored_user", response.data)
        
        # Verify in DB
        entity = MonitoredEntity.query.filter_by(target="@monitored_user").first()
        self.assertIsNotNone(entity)
        self.assertEqual(entity.target_type, "Username")
        
        # 2. Simulate sensor check
        response = self.client.post("/watchlist/simulate-activity", follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Simulation run: Activity alert created", response.data)
        
        # Status should be Alerted
        self.assertEqual(entity.status, "Alerted")
        
        # 3. Toggle off (remove)
        response = self.client.post(
            "/watchlist/toggle",
            data={"target": "@monitored_user", "target_type": "Username"},
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Stopped monitoring: @monitored_user", response.data)
        self.assertIsNone(MonitoredEntity.query.filter_by(target="@monitored_user").first())

    def test_copilot_endpoint(self):
        """Test the AI Copilot chat dialogue endpoint and its fallback responses."""
        self.login("testadmin", self.admin_password)
        
        case = Case(case_title="Copilot Case", description="Suspicious footprint notes.", priority="High")
        db.session.add(case)
        db.session.commit()
        
        # Test case brief prompt
        response = self.client.post(
            f"/case/{case.id}/copilot",
            json={"message": "Generate a brief summary of this case"},
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIsNotNone(data)
        self.assertIn("response", data)
        self.assertIn("Briefing Summary", data["response"])

        # Test next steps prompt
        response = self.client.post(
            f"/case/{case.id}/copilot",
            json={"message": "Suggest next OSINT steps"},
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("Suggested Next", data["response"])

    def test_case_first_investigation_creation(self):
        """Test Case-First OSINT scan trigger automatically links the new scan to the Case context."""
        self.login("testadmin", self.admin_password)
        
        case = Case(case_title="Target Case", description="Scanning target cluster.", priority="Medium")
        db.session.add(case)
        db.session.commit()
        
        # Post request to create investigation linked to Case
        response = self.client.post(
            "/investigation/create",
            data={
                "target": "target_user",
                "target_type": "Username",
                "priority": "High",
                "case_id": str(case.id)
            },
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        
        # Verify investigation is linked to Case
        inv = Investigation.query.filter_by(target="target_user").first()
        self.assertIsNotNone(inv)
        self.assertEqual(inv.case_id, case.id)
        self.assertEqual(inv.priority, "High")

    def test_relationship_graph_generator(self):
        """Test autonomous relationship graph endpoint payload and intelligence summary compiler."""
        self.login("testadmin", self.admin_password)
        
        # Create a case with indicators that trigger alias heuristics
        case = Case(
            case_title="Relationship Case",
            description="Suspect handle is @analyst_test and email is analyst_test@protonmail.com",
            priority="High"
        )
        db.session.add(case)
        db.session.commit()
        
        response = self.client.get(f"/case/{case.id}/graph-data")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        
        # 1. Structure Verification
        self.assertIn("nodes", data)
        self.assertIn("edges", data)
        self.assertIn("summary", data)
        
        summary = data["summary"]
        self.assertIn("totalEntities", summary)
        self.assertIn("totalRelationships", summary)
        self.assertIn("mostConnected", summary)
        self.assertIn("potentialAliases", summary)
        self.assertIn("keyInvestigationInsights", summary)
        
        # 2. Edge Metadata Verification (Explainable Relationships)
        edges = data["edges"]
        self.assertTrue(len(edges) > 0)
        for edge in edges:
            self.assertIn("from", edge)
            self.assertIn("to", edge)
            self.assertIn("label", edge)
            self.assertIn("relationType", edge)
            self.assertIn("confidence", edge)
            self.assertIn("source", edge)
            self.assertIn("evidence", edge)
            self.assertIn("timestamp", edge)
            
        # 3. Alias Matching Verification
        aliases = summary["potentialAliases"]
        self.assertTrue(any("analyst_test" in alias for alias in aliases))
        
        # Confirm that the possible_alias edge was created in edges list
        has_alias_edge = any(e["relationType"] == "possible_alias" for e in edges)
        self.assertTrue(has_alias_edge)

    def test_image_upload_and_exif_extraction(self):
        """Test file uploads, pillow-based dimension/EXIF extraction, and DB metadata storage."""
        self.login("testadmin", self.admin_password)
        
        # 1. Create a Case
        case = Case(case_title="Upload Test Case", description="Uploading test evidence.", priority="Medium")
        db.session.add(case)
        db.session.commit()
        
        # 2. Create a mock image with PIL and EXIF tags
        from PIL import Image
        import io
        import json
        
        img = Image.new('RGB', (120, 80), color='blue')
        exif = img.getexif()
        exif[271] = "MockMake"
        exif[272] = "MockModel"
        
        img_bytes = io.BytesIO()
        img.save(img_bytes, format='JPEG', exif=exif)
        img_bytes.seek(0)
        
        # 3. Post the mock image to add-evidence
        response = self.client.post(
            f"/case/{case.id}/add-evidence",
            data={
                "title": "Suspect Camera Photo",
                "evidence_file": (img_bytes, "suspect_camera.jpg"),
                "evidence_type": "Screenshot"
            },
            content_type="multipart/form-data",
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        
        # 4. Verify evidence was added and metadata was parsed
        ev = CaseEvidence.query.filter_by(case_id=case.id, title="Suspect Camera Photo").first()
        self.assertIsNotNone(ev)
        self.assertEqual(ev.evidence_type, "Screenshot")
        
        meta = json.loads(ev.metadata_json)
        self.assertIn("SHA-256 Hash", meta)
        self.assertEqual(meta.get("Dimensions"), "120 x 80 px")
        self.assertEqual(meta.get("File Format"), "JPEG")
        self.assertIn("EXIF Metadata", meta)
        self.assertEqual(meta["EXIF Metadata"].get("Make"), "MockMake")
        self.assertEqual(meta["EXIF Metadata"].get("Model"), "MockModel")

    def test_duplicate_evidence_blocking(self):
        """Test that duplicate evidence uploads with identical cryptographic hash are blocked."""
        self.login("testadmin", self.admin_password)
        
        # Create Case
        case = Case(case_title="Evidence Dup Case", description="Scanning duplicates.", priority="Medium")
        db.session.add(case)
        db.session.commit()
        
        # Mock file
        import io
        file_data1 = io.BytesIO(b"cryptographic signature test bytes")
        file_data2 = io.BytesIO(b"cryptographic signature test bytes")
        
        # Upload first time
        resp1 = self.client.post(
            f"/case/{case.id}/add-evidence",
            data={
                "title": "Evidence First",
                "evidence_file": (file_data1, "file1.txt"),
                "evidence_type": "Document"
            },
            content_type="multipart/form-data",
            follow_redirects=True
        )
        self.assertEqual(resp1.status_code, 200)
        
        # Upload exact same bytes a second time
        resp2 = self.client.post(
            f"/case/{case.id}/add-evidence",
            data={
                "title": "Evidence Second Duplicate",
                "evidence_file": (file_data2, "file2.txt"),
                "evidence_type": "Document"
            },
            content_type="multipart/form-data",
            follow_redirects=True
        )
        self.assertEqual(resp2.status_code, 200)
        self.assertIn(b"Duplicate check alert", resp2.data)
        
        # Ensure only 1 evidence is in database
        ev_count = CaseEvidence.query.filter_by(case_id=case.id).count()
        self.assertEqual(ev_count, 1)

    def test_reopen_and_delete_case(self):
        """Test admin action: reopen closed case, and delete case (with unlinking)."""
        self.login("testadmin", self.admin_password)
        
        # 1. Create a case
        case = Case(case_title="Lifecycle Case", description="Will be closed, reopened, and deleted", priority="High")
        db.session.add(case)
        db.session.commit()
        
        # Link an alert to it
        alert = Alert(platform="Telegram", username="@suspect", alert_type="Crypto Fraud", severity="High", case_id=case.id, status="Converted To Case")
        db.session.add(alert)
        db.session.commit()
        
        # Close the case
        response = self.client.post(f"/case/{case.id}/close", follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(case.status, "Closed")
        self.assertIsNotNone(case.closed_at)
        
        # Reopen the case
        response = self.client.post(f"/case/{case.id}/reopen", follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(case.status, "Open")
        self.assertIsNone(case.closed_at)
        
        # Delete the case
        response = self.client.post(f"/case/{case.id}/delete", follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        
        # Verify case is deleted
        deleted_case = db.session.get(Case, case.id)
        self.assertIsNone(deleted_case)
        
        # Verify linked alert is unlinked and status is reset
        self.assertIsNone(alert.case_id)
        self.assertEqual(alert.status, "Escalated")

    def test_case_search_filtering(self):
        """Test case list endpoint filtering by search query, priority, and status."""
        self.login("testadmin", self.admin_password)
        
        case1 = Case(case_title="Target Search Alpha", description="Description", priority="High", status="Open")
        case2 = Case(case_title="Beta Investigation", description="Description", priority="Low", status="Closed")
        db.session.add_all([case1, case2])
        db.session.commit()
        
        # Search by keyword
        resp = self.client.get("/cases?search=Alpha")
        self.assertIn(b"Target Search Alpha", resp.data)
        self.assertNotIn(b"Beta Investigation", resp.data)
        
        # Filter by priority
        resp = self.client.get("/cases?priority=Low")
        self.assertIn(b"Beta Investigation", resp.data)
        self.assertNotIn(b"Target Search Alpha", resp.data)
        
        # Filter by status
        resp = self.client.get("/cases?status=Closed")
        self.assertIn(b"Beta Investigation", resp.data)
        self.assertNotIn(b"Target Search Alpha", resp.data)

    def test_duplicate_case_creation_blocking(self):
        """Test that case creation enforces unique case-insensitive title checks."""
        self.login("testadmin", self.admin_password)
        
        # Create first case
        resp1 = self.client.post(
            "/case/create",
            data={
                "case_title": "Unique Case Operation",
                "description": "First description.",
                "priority": "Medium"
            },
            follow_redirects=True
        )
        self.assertEqual(resp1.status_code, 200)
        self.assertIn(b"created successfully", resp1.data)
        
        # Try to create duplicate case
        resp2 = self.client.post(
            "/case/create",
            data={
                "case_title": "unique case operation",
                "description": "Second description.",
                "priority": "High"
            },
            follow_redirects=True
        )
        self.assertEqual(resp2.status_code, 200)
        self.assertIn(b"Duplicate Case Alert", resp2.data)
        
        # Verify only 1 case exists
        cases = Case.query.filter(Case.case_title.ilike("Unique Case Operation")).all()
        self.assertEqual(len(cases), 1)

    def test_duplicate_investigation_blocking(self):
        """Test that creating a scan fails if a scan targeting the same value/type is already on the Case."""
        self.login("testadmin", self.admin_password)
        
        case = Case(case_title="Scan Dup Case", description="Description", priority="Medium")
        db.session.add(case)
        db.session.commit()
        
        # 1. Create first investigation
        resp1 = self.client.post(
            "/investigation/create",
            data={
                "target": "target_victim",
                "target_type": "Username",
                "priority": "Medium",
                "case_id": str(case.id)
            },
            follow_redirects=True
        )
        self.assertEqual(resp1.status_code, 200)
        
        # 2. Try to create duplicate investigation under the same case
        resp2 = self.client.post(
            "/investigation/create",
            data={
                "target": "target_victim",
                "target_type": "Username",
                "priority": "High",
                "case_id": str(case.id)
            },
            follow_redirects=True
        )
        self.assertEqual(resp2.status_code, 200)
        self.assertIn(b"Duplicate Target Check", resp2.data)
        
        # Ensure only 1 investigation exists
        inv_count = Investigation.query.filter_by(case_id=case.id, target="target_victim").count()
        self.assertEqual(inv_count, 1)

    def test_image_global_search(self):
        """Test global search with uploaded images matching evidence SHA-256 hashes."""
        self.login("testadmin", self.admin_password)
        
        # Create Case & evidence
        case = Case(case_title="Search Image Case", description="Description", priority="Medium")
        db.session.add(case)
        db.session.commit()
        
        # Create a mock file and save as evidence
        import io
        import hashlib
        import json
        
        file_bytes = b"image content for searching"
        sha256_hash = hashlib.sha256(file_bytes).hexdigest()
        
        ev = CaseEvidence(
            case_id=case.id,
            title="Searched Image Evidence",
            description="/static/uploads/searched_image.jpg",
            evidence_type="Screenshot",
            added_by="testadmin",
            metadata_json=json.dumps({
                "SHA-256 Hash": sha256_hash,
                "File Format": "JPEG",
                "Uploaded File Path": "/static/uploads/searched_image.jpg"
            })
        )
        db.session.add(ev)
        db.session.commit()
        
        # Perform search by uploading the exact image
        img_file = io.BytesIO(file_bytes)
        response = self.client.post(
            "/search",
            data={
                "search_image": (img_file, "searched_image.jpg")
            },
            content_type="multipart/form-data",
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Image Hash:", response.data)
        self.assertIn(sha256_hash.encode(), response.data)
        self.assertIn(b"Searched Image Evidence", response.data)

    def test_osint_workspace_lifecycle(self):
        """Test the new OSINT analyst workstation workflow."""
        # 1. Login
        self.login("testofficer", self.officer_password)
        
        # Create a case for linking
        case = Case(
            case_title="OSINT Workspace Test Case",
            description="OSINT testing details.",
            priority="Medium",
            assigned_officer="testofficer"
        )
        db.session.add(case)
        db.session.commit()
        
        # 2. Check /osint workspace loads successfully
        response = self.client.get("/osint")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"OSINT Analyst Workstation Console", response.data)
        
        # 3. Trigger a tool run (e.g. Sherlock with target test_user) via POST /osint/run
        response = self.client.post(
            "/osint/run",
            data={
                "tool_name": "Sherlock",
                "query": "test_user",
                "case_id": str(case.id),
                "alert_id": ""
            },
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"execution completed successfully", response.data)
        
        # Check that a ToolExecution record was created
        exec_record = db.session.query(ToolExecution).filter_by(tool_name="Sherlock", query="test_user").first()
        self.assertIsNotNone(exec_record)
        self.assertEqual(exec_record.status, "Completed")
        self.assertEqual(exec_record.case_id, case.id)
        
        # 4. Check details view load
        response = self.client.get(f"/osint/execution/{exec_record.id}")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Scan Execution Auditor", response.data)
        self.assertIn(b"Sherlock", response.data)
        self.assertIn(b"test_user", response.data)
        
        # 5. Check log download works
        response = self.client.get(f"/osint/execution/{exec_record.id}/download")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Content-Type"].lower(), "text/plain; charset=utf-8")
        self.assertIn(b"Sherlock/Maigret Search Intel Log", response.data)
        
        # 6. Check retrospective binding to case
        # First, let's create a new case to link to, since it's already linked to case.id
        new_case = Case(
            case_title="Retrospective Case",
            description="OSINT binding details.",
            priority="Low",
            assigned_officer="testofficer"
        )
        db.session.add(new_case)
        db.session.commit()
        
        # Unlink the execution first to allow attaching it
        exec_record.case_id = None
        db.session.commit()
        
        response = self.client.post(
            f"/osint/execution/{exec_record.id}/attach",
            data={
                "case_id": str(new_case.id),
                "alert_id": ""
            },
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"successfully attached to Case file", response.data)
        self.assertEqual(exec_record.case_id, new_case.id)
        
        # 7. Check history log endpoint lists it
        response = self.client.get("/osint/history")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Subprocess Execution Audit Log Registry", response.data)
        self.assertIn(b"Sherlock", response.data)
        self.assertIn(b"test_user", response.data)

    def test_new_tools_execution_lifecycle(self):
        """Test execution and mock fallbacks of newly integrated OSINT tools."""
        self.login("testofficer", self.officer_password)
        case = Case(case_title="New Tools Test Case", description="Scanning with new tools.", priority="Low", assigned_officer="testofficer")
        db.session.add(case)
        db.session.commit()

        tools_to_test = [
            ("email2phonenumber", "test_victim@email.com"),
            ("amass", "suspect-infra.net"),
            ("exiftool", "http://server/uploads/image.jpg")
        ]

        for tool_name, query in tools_to_test:
            response = self.client.post(
                "/osint/run",
                data={
                    "tool_name": tool_name,
                    "query": query,
                    "case_id": str(case.id),
                    "alert_id": ""
                },
                follow_redirects=True
            )
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"execution completed successfully", response.data)
            
            exec_record = db.session.query(ToolExecution).filter_by(tool_name=tool_name, query=query).first()
            self.assertIsNotNone(exec_record)
            self.assertEqual(exec_record.status, "Completed")
            self.assertIn(tool_name.lower(), exec_record.raw_output.lower())

    def test_youtube_lifecycle(self):
        """Test the YouTube Intelligence and Metadata snapshots lifecycle."""
        # 1. Login
        self.login("testofficer", self.officer_password)

        # Create Case
        case = Case(
            case_title="YouTube Target Case",
            description="Details of case.",
            priority="Medium",
            assigned_officer="testofficer"
        )
        db.session.add(case)
        db.session.commit()

        # 2. Renders search cockpit
        response = self.client.get("/youtube")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"YouTube Intelligence & Metadata Workstation", response.data)

        # 3. Analyze query (Scam BTC giveaway video url)
        response = self.client.post(
            "/youtube/analyze",
            data={
                "query": "https://www.youtube.com/watch?v=dQw4w9WgXcQ&term=crypto",
                "analysis_type": "video",
                "case_id": str(case.id),
                "alert_id": ""
            },
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"metadata extracted and preserved successfully", response.data)

        # Verify DB insertion
        record = db.session.query(YouTubeAnalysis).filter_by(investigator="testofficer").first()
        self.assertIsNotNone(record)
        self.assertEqual(record.analysis_type, "video")
        self.assertEqual(record.case_id, case.id)
        self.assertIn("cryptocurrency giveaway", record.summary)

        # 4. View results page
        response = self.client.get(f"/youtube/analysis/{record.id}")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"YouTube Metadata Record", response.data)
        self.assertIn(b"FREE BITCOIN GIVEAWAY", response.data)

        # 5. Save investigator notes
        response = self.client.post(
            f"/youtube/analysis/{record.id}/notes",
            data={"analyst_notes": "Forensic remarks text sample."},
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"forensic remarks updated", response.data)
        self.assertEqual(record.analyst_notes, "Forensic remarks text sample.")

        # 6. Retrospective binding
        new_case = Case(
            case_title="Second Case File",
            description="Details.",
            priority="Low",
            assigned_officer="testofficer"
        )
        db.session.add(new_case)
        db.session.commit()

        # Unlink case first
        record.case_id = None
        db.session.commit()

        response = self.client.post(
            f"/youtube/analysis/{record.id}/attach",
            data={
                "case_id": str(new_case.id),
                "alert_id": ""
            },
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"attached to Case portfolio", response.data)
        self.assertEqual(record.case_id, new_case.id)

        # 7. Check history
        response = self.client.get("/youtube/history")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"YouTube Investigations History Logs", response.data)
        self.assertIn(b"dQw4w9WgXcQ", response.data)

        # 8. Deletion
        response = self.client.post(
            f"/youtube/analysis/{record.id}/delete",
            follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"analysis snapshot deleted", response.data)
        
        # Verify DB deletion
        deleted_record = db.session.get(YouTubeAnalysis, record.id)
        self.assertIsNone(deleted_record)

    def test_threat_intelligence_integration(self):
        """Test Threat Intelligence features: Indicator CRUD, Feeds sync, API endpoints, Report exports, Audit logging."""
        # 1. Login as admin
        self.login("testadmin", self.admin_password)

        # Create a case for testing
        case = Case(case_title="Threat Intel Test Case", description="Testing indicators & exports.", priority="Medium")
        db.session.add(case)
        db.session.commit()

        # 2. Indicator CRUD test via web UI routes
        # Create Indicator
        resp = self.client.post(
            "/indicator/create",
            data={
                "value": "threat-domain-test.com",
                "type": "Domain",
                "severity": "High",
                "confidence": "85",
                "source": "Manual Analyst Intake",
                "description": "Registered threat node under test.",
                "tags": "malware, test",
                "case_id": str(case.id)
            },
            follow_redirects=True
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"created successfully", resp.data)

        # Verify database model was populated
        ind = Indicator.query.filter_by(value="threat-domain-test.com").first()
        self.assertIsNotNone(ind)
        self.assertEqual(ind.severity, "High")
        self.assertEqual(ind.confidence, 85)
        self.assertEqual(ind.case_id, case.id)

        # Edit Indicator
        resp = self.client.post(
            f"/indicator/{ind.id}/edit",
            data={
                "severity": "Critical",
                "confidence": "95",
                "source": "Updated Source Info",
                "description": "Updated description payload.",
                "tags": "malware, test, critical",
                "case_id": ""
            },
            follow_redirects=True
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"updated", resp.data)
        self.assertEqual(ind.severity, "Critical")
        self.assertEqual(ind.confidence, 95)
        self.assertIsNone(ind.case_id)

        # Search list page
        resp = self.client.get("/indicators?query=threat-domain-test.com")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"threat-domain-test.com", resp.data)

        # 3. Threat Feed import test (REST Endpoint Ingestion & File Parse)
        from unittest.mock import patch, MagicMock
        
        # Mock urlopen
        mock_response = MagicMock()
        mock_response.read.return_value = b'[{"value": "api-threat-url.com", "type": "Domain", "severity": "High", "confidence": 90}]'
        mock_response.__enter__.return_value = mock_response
        
        with patch('urllib.request.urlopen', return_value=mock_response):
            # Ingest from URL
            resp = self.client.post(
                "/feeds/import/url",
                data={
                    "feed_name": "Test Remote Feed API",
                    "feed_url": "https://threats-api.local/feed"
                },
                follow_redirects=True
            )
            self.assertEqual(resp.status_code, 200)
            self.assertIn(b"synchronized", resp.data)
            self.assertIsNotNone(Indicator.query.filter_by(value="api-threat-url.com").first())

        # JSON file import
        import io
        import json
        json_file_data = b'[{"value": "file-threat-json.com", "type": "Domain", "severity": "Medium", "confidence": 75}]'
        resp = self.client.post(
            "/feeds/import/file",
            data={
                "feed_name": "Test Upload JSON Feed",
                "feed_file": (io.BytesIO(json_file_data), "threats.json")
            },
            content_type="multipart/form-data",
            follow_redirects=True
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Successfully imported", resp.data)
        self.assertIsNotNone(Indicator.query.filter_by(value="file-threat-json.com").first())

        # CSV file import
        csv_file_data = b"value,type,severity,confidence,tags,description\nfile-threat-csv.com,Domain,High,80,csv_test,Malicious domain from csv\n"
        resp = self.client.post(
            "/feeds/import/file",
            data={
                "feed_name": "Test Upload CSV Feed",
                "feed_file": (io.BytesIO(csv_file_data), "threats.csv")
            },
            content_type="multipart/form-data",
            follow_redirects=True
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Successfully imported", resp.data)
        self.assertIsNotNone(Indicator.query.filter_by(value="file-threat-csv.com").first())

        # 4. REST API endpoints
        # GET /api/v1/stats
        resp = self.client.get("/api/v1/stats")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data.decode('utf-8'))
        self.assertEqual(data["status"], "success")
        self.assertIn("total_indicators", data["data"])

        # GET /api/v1/indicators
        resp = self.client.get("/api/v1/indicators")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data.decode('utf-8'))
        self.assertEqual(data["status"], "success")
        self.assertIn("data", data)

        # POST /api/v1/indicators
        resp = self.client.post(
            "/api/v1/indicators",
            json={
                "value": "api-threat-post.com",
                "type": "Domain",
                "severity": "Medium",
                "confidence": 60,
                "source": "REST API Unit Test",
                "description": "API created IOC.",
                "tags": "api, test"
            }
        )
        self.assertEqual(resp.status_code, 201)
        data = json.loads(resp.data.decode('utf-8'))
        self.assertEqual(data["status"], "success")
        self.assertIsNotNone(Indicator.query.filter_by(value="api-threat-post.com").first())

        # GET /api/v1/cases
        resp = self.client.get("/api/v1/cases")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data.decode('utf-8'))
        self.assertEqual(data["status"], "success")

        # GET /api/v1/reports
        resp = self.client.get("/api/v1/reports")
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data.decode('utf-8'))
        self.assertEqual(data["status"], "success")

        # 5. One-Click Report Exports
        # Export PDF
        resp = self.client.get(f"/case/{case.id}/report/export?format=pdf")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers["Content-Type"], "application/pdf")
        self.assertTrue(len(resp.data) > 0)

        # Export DOCX
        resp = self.client.get(f"/case/{case.id}/report/export?format=docx")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers["Content-Type"], "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
        self.assertTrue(len(resp.data) > 0)

        # Export MD
        resp = self.client.get(f"/case/{case.id}/report/export?format=md")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers["Content-Type"].split(';')[0], "text/markdown")
        self.assertTrue(len(resp.data) > 0)

        # Export JSON
        resp = self.client.get(f"/case/{case.id}/report/export?format=json")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers["Content-Type"].split(';')[0], "application/json")
        self.assertTrue(len(resp.data) > 0)

        # 6. Audit Logging validation
        # Verify Audit Log entry exists
        report_audit = AuditLog.query.filter(AuditLog.description.like(f"%Case #{case.id}%")).first()
        self.assertIsNotNone(report_audit)
        self.assertEqual(report_audit.event_type, "Report Generation")

        # Clean up
        resp = self.client.post(f"/indicator/{ind.id}/delete", follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

if __name__ == "__main__":
    unittest.main()
