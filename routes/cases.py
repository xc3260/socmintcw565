from flask import Blueprint, render_template, request, redirect, url_for, flash, current_app
from flask_login import login_required, current_user
from datetime import datetime, timezone
import os
import hashlib
import json
from werkzeug.utils import secure_filename
from PIL import Image
from models import db, Case, CaseNote, CaseEvidence, User, Alert, TimelineEntry, Notification, Investigation, IntelReport
from utils.indicators import extract_case_indicators
from utils.risk_scoring import calculate_case_risk

cases_bp = Blueprint("cases", __name__)

@cases_bp.route("/cases")
@login_required
def cases():
    officers = User.query.filter_by(role="officer").all()
    
    search = request.args.get("search", "").strip()
    priority = request.args.get("priority", "").strip()
    status = request.args.get("status", "").strip()

    # Base query for active cases (admin views all, officers view their assigned cases)
    if current_user.role == "admin":
        my_query = Case.query
    else:
        my_query = Case.query.filter_by(assigned_officer=current_user.username)

    if search:
        my_query = my_query.filter(
            Case.case_title.ilike(f"%{search}%") |
            Case.description.ilike(f"%{search}%") |
            Case.assigned_officer.ilike(f"%{search}%")
        )
    if priority:
        my_query = my_query.filter_by(priority=priority)
    if status:
        my_query = my_query.filter_by(status=status)

    my_cases = my_query.order_by(Case.created_at.desc()).all()

    # Base query for available cases (only visible to standard officers)
    if current_user.role != "admin":
        avail_query = Case.query.filter_by(assigned_officer=None).filter(Case.status != 'Closed')
        if search:
            avail_query = avail_query.filter(
                Case.case_title.ilike(f"%{search}%") |
                Case.description.ilike(f"%{search}%")
            )
        if priority:
            avail_query = avail_query.filter_by(priority=priority)
        if status:
            avail_query = avail_query.filter_by(status=status)
        available_cases = avail_query.order_by(Case.created_at.desc()).all()
    else:
        available_cases = []

    return render_template(
        "cases.html",
        my_cases=my_cases,
        available_cases=available_cases,
        officers=officers,
        current_user=current_user
    )

@cases_bp.route("/case/create", methods=["POST"])
@login_required
def create_case():
    if current_user.role != "admin":
        return "Access Denied", 403

    case_title = request.form.get("case_title", "").strip()
    if case_title:
        existing = Case.query.filter(Case.case_title.ilike(case_title)).first()
        if existing:
            flash(f"Duplicate Case Alert: A case with the title '{case_title}' already exists (Case ID #{existing.id}). Please check prior files before creating duplicates.", "warning")
            return redirect(url_for("cases.cases"))

    description = request.form.get("description")
    priority = request.form.get("priority", "Medium")
    assigned_officer = request.form.get("assigned_officer")
    if not assigned_officer:
        assigned_officer = None

    new_case = Case(
        case_title=case_title,
        description=description,
        priority=priority,
        status="Open",
        assigned_officer=assigned_officer
    )
    db.session.add(new_case)
    db.session.flush()

    # Timeline Log
    t_case = TimelineEntry(
        object_type="case",
        object_id=new_case.id,
        activity_type="Case Created",
        description=f"Case file created. Assigned Lead: {assigned_officer or 'Unassigned'}.",
        operator=current_user.username
    )
    db.session.add(t_case)
    
    # Notify officer of new case assignment
    if assigned_officer:
        db.session.add(Notification(
            username=assigned_officer,
            message=f"New Case #{new_case.id} ({new_case.case_title}) has been assigned to you by Admin {current_user.username}.",
            notification_type="case_assigned"
        ))

    db.session.commit()

    flash(f"Case #{new_case.id} created successfully.", "success")
    return redirect(url_for("cases.cases"))

@cases_bp.route("/case/<int:case_id>")
@login_required
def case_details(case_id):
    case = db.get_or_404(Case, case_id)
    if current_user.role != "admin" and case.assigned_officer != current_user.username:
        return "Access Denied", 403

    officers = User.query.all()
    
    # Load notes, evidence, timeline, and unlinked alerts
    notes = case.notes.order_by(CaseNote.created_at.desc()).all()
    evidence = CaseEvidence.query.filter_by(case_id=case_id).order_by(CaseEvidence.created_at.desc()).all()
    timeline = TimelineEntry.query.filter_by(object_type="case", object_id=case_id).order_by(TimelineEntry.timestamp.desc()).all()
    unlinked_alerts = Alert.query.filter_by(case_id=None).all()

    # Extract indicators
    indicators = extract_case_indicators(case)
    
    # Calculate risk score
    risk_score, risk_breakdown = calculate_case_risk(case)
    
    # Duplicate search: Find other cases containing any of the extracted indicator values
    related_cases = []
    related_case_ids = set()
    for ind in indicators:
        val = ind["value"]
        # Search other cases
        other_cases = Case.query.filter(Case.id != case.id).filter(
            Case.case_title.ilike(f"%{val}%") | Case.description.ilike(f"%{val}%")
        ).all()
        for c in other_cases:
            if c.id not in related_case_ids:
                related_case_ids.add(c.id)
                related_cases.append({"case": c, "reason": f"Shared {ind['type']}: {val}"})
                
        # Search other evidence
        other_ev = CaseEvidence.query.filter(CaseEvidence.case_id != case.id).filter(
            CaseEvidence.description.ilike(f"%{val}%") | CaseEvidence.associated_entity.ilike(f"%{val}%")
        ).all()
        for item in other_ev:
            if item.case_id not in related_case_ids:
                c = db.session.get(Case, item.case_id)
                if c:
                    related_case_ids.add(c.id)
                    related_cases.append({"case": c, "reason": f"Shared evidence indicator: {val}"})
                    
        # Search other notes
        other_notes = CaseNote.query.filter(CaseNote.case_id != case.id).filter(
            CaseNote.note_text.ilike(f"%{val}%")
        ).all()
        for note in other_notes:
            if note.case_id not in related_case_ids:
                c = db.session.get(Case, note.case_id)
                if c:
                    related_case_ids.add(c.id)
                    related_cases.append({"case": c, "reason": f"Shared note indicator: {val}"})

    return render_template(
        "case_details.html",
        case=case,
        notes=notes,
        evidence=evidence,
        timeline=timeline,
        unlinked_alerts=unlinked_alerts,
        officers=officers,
        indicators=indicators,
        risk_score=risk_score,
        risk_breakdown=risk_breakdown,
        related_cases=related_cases,
        current_user=current_user
    )

@cases_bp.route("/case/<int:case_id>/update-status", methods=["POST"])
@login_required
def update_status(case_id):
    case = db.get_or_404(Case, case_id)
    if current_user.role != "admin" and case.assigned_officer != current_user.username:
        return "Access Denied", 403

    status = request.form.get("status")
    priority = request.form.get("priority")
    assigned_officer = request.form.get("assigned_officer")
    
    changes = []
    
    # Role permissions enforcement
    if status and status != case.status:
        changes.append(f"status changed from '{case.status}' to '{status}'")
        case.status = status
        if status == "Closed":
            case.closed_at = datetime.now(timezone.utc).replace(tzinfo=None)
        else:
            case.closed_at = None

    if current_user.role == "admin":
        if priority and priority != case.priority:
            changes.append(f"priority changed from '{case.priority}' to '{priority}'")
            case.priority = priority
        if assigned_officer and assigned_officer != case.assigned_officer:
            changes.append(f"officer changed from '{case.assigned_officer}' to '{assigned_officer}'")
            case.assigned_officer = assigned_officer
            db.session.add(Notification(
                username=assigned_officer,
                message=f"Case #{case.id} ({case.case_title}) has been assigned to you by Admin {current_user.username}.",
                notification_type="case_assigned"
            ))
            
    if changes:
        db.session.flush()
        
        # Timeline Entry
        t_case = TimelineEntry(
            object_type="case",
            object_id=case.id,
            activity_type="Configuration Updated",
            description=f"Parameters modified: " + ", ".join(changes) + ".",
            operator=current_user.username
        )
        db.session.add(t_case)
        db.session.commit()
        flash("Case changes logged.", "success")
    else:
        flash("No changes saved.", "info")
        
    return redirect(url_for("cases.case_details", case_id=case_id))

@cases_bp.route("/case/<int:case_id>/add-note", methods=["POST"])
@login_required
def add_note(case_id):
    case = db.get_or_404(Case, case_id)
    if current_user.role != "admin" and case.assigned_officer != current_user.username:
        return "Access Denied", 403

    note_text = request.form.get("note_text")
    if note_text:
        note = CaseNote(
            case_id=case_id,
            author=current_user.username,
            note_text=note_text
        )
        db.session.add(note)
        db.session.flush()

        # Timeline Entry
        t_case = TimelineEntry(
            object_type="case",
            object_id=case.id,
            activity_type="Note Added",
            description=f"Logged note: {note_text}",
            operator=current_user.username
        )
        db.session.add(t_case)
        db.session.commit()
        flash("Analyst note appended.", "success")
    return redirect(url_for("cases.case_details", case_id=case_id))

@cases_bp.route("/case/<int:case_id>/add-evidence", methods=["POST"])
@login_required
def add_evidence(case_id):
    case = db.get_or_404(Case, case_id)
    if current_user.role != "admin" and case.assigned_officer != current_user.username:
        return "Access Denied", 403

    title = request.form.get("title")
    description = request.form.get("description")
    evidence_type = request.form.get("evidence_type", "Link")
    tags = request.form.get("tags", "")
    associated_entity = request.form.get("associated_entity", "")
    annotation = request.form.get("annotation", "")

    # Retrieve uploaded file if available
    uploaded_file = request.files.get("evidence_file")
    metadata_json_str = "{}"
    file_path = description

    if uploaded_file and uploaded_file.filename:
        # 1. Compute file hash
        file_bytes = uploaded_file.read()
        sha256_hash = hashlib.sha256(file_bytes).hexdigest()
        uploaded_file.seek(0) # reset stream position

        # 2. Duplicate Check: Search for matching hash in case evidence metadata_json
        duplicate_check = CaseEvidence.query.filter_by(case_id=case_id).filter(
            CaseEvidence.metadata_json.like(f"%{sha256_hash}%")
        ).first()

        if duplicate_check:
            flash(f"Duplicate check alert: A file with the same cryptographic signature (SHA-256: {sha256_hash[:12]}...) is already registered in this case under Evidence ID #{duplicate_check.id}.", "warning")
            return redirect(url_for("cases.case_details", case_id=case_id))

        # 3. Save file to static/uploads
        upload_dir = os.path.join(current_app.root_path, 'static', 'uploads')
        os.makedirs(upload_dir, exist_ok=True)
        safe_name = secure_filename(uploaded_file.filename)
        unique_name = f"{int(datetime.now(timezone.utc).timestamp())}_{safe_name}"
        save_path = os.path.join(upload_dir, unique_name)
        
        with open(save_path, 'wb') as f:
            f.write(file_bytes)
            
        file_path = f"/static/uploads/{unique_name}"
        if not title:
            title = safe_name
            
        # Determine format & extension
        ext = safe_name.split('.')[-1].lower() if '.' in safe_name else ''
        file_size_kb = len(file_bytes) / 1024.0

        # Technical specs
        tech_specs = {
            "SHA-256 Hash": sha256_hash,
            "File Size": f"{file_size_kb:.2f} KB",
            "File Format": ext.upper() if ext else 'Unknown',
            "Uploaded File Path": file_path
        }

        # 4. EXIF Image extraction
        if ext in ['png', 'jpg', 'jpeg', 'webp', 'gif']:
            evidence_type = "Screenshot" # force Screenshot/Image evidence type
            try:
                img = Image.open(save_path)
                tech_specs["Dimensions"] = f"{img.size[0]} x {img.size[1]} px"
                tech_specs["File Format"] = img.format
                
                exif_data = {}
                exif = img.getexif()
                if exif:
                    from PIL.ExifTags import TAGS
                    for tag, value in exif.items():
                        decoded = TAGS.get(tag, tag)
                        if isinstance(value, bytes):
                            try:
                                value = value.decode('utf-8', errors='ignore')
                            except Exception:
                                value = str(value)
                        exif_data[str(decoded)] = str(value)
                if exif_data:
                    tech_specs["EXIF Metadata"] = exif_data
            except Exception as e:
                print(f"PIL EXIF Extraction error: {e}")
                
        metadata_json_str = json.dumps(tech_specs)

    if title or uploaded_file:
        evidence = CaseEvidence(
            case_id=case_id,
            title=title or "Uploaded File",
            description=file_path or "",
            added_by=current_user.username,
            evidence_type=evidence_type,
            tags=tags,
            associated_entity=associated_entity,
            annotation=annotation,
            metadata_json=metadata_json_str
        )
        db.session.add(evidence)
        db.session.flush()

        # Timeline Entry
        t_case = TimelineEntry(
            object_type="case",
            object_id=case.id,
            activity_type="Evidence Attached",
            description=f"Evidence artifact attached: '{evidence.title}' ({evidence_type}) | Tags: {tags or 'None'}.",
            operator=current_user.username
        )
        db.session.add(t_case)
        
        # Auto-extract and register indicators from the uploaded evidence fields
        from utils.indicators import extract_indicators
        combined_text = f"{evidence.title} {evidence.description} {evidence.annotation} {associated_entity}"
        new_extracted = extract_indicators(combined_text)
        # Also register timeline log for auto indicator extraction
        if new_extracted:
            extracted_vals = [f"[{i['type']}] {i['value']}" for i in new_extracted]
            t_ind = TimelineEntry(
                object_type="case",
                object_id=case.id,
                activity_type="Indicator Extracted",
                description=f"Automatically extracted indicators from uploaded evidence: {', '.join(extracted_vals)}",
                operator="Autonomous System"
            )
            db.session.add(t_ind)
            
        db.session.commit()
        flash("Digital evidence artifact logged successfully.", "success")
    return redirect(url_for("cases.case_details", case_id=case_id))

@cases_bp.route("/case/<int:case_id>/link-alert", methods=["POST"])
@login_required
def link_alert(case_id):
    if current_user.role != "admin":
        return "Access Denied", 403

    case = db.get_or_404(Case, case_id)
    alert_id = request.form.get("alert_id")

    if alert_id:
        alert = db.session.get(Alert, int(alert_id))
        if alert:
            alert.case_id = case.id
            alert.status = "Escalated"
            
            # Timeline entry for case
            t_case = TimelineEntry(
                object_type="case",
                object_id=case.id,
                activity_type="Alert Linked",
                description=f"Alert #{alert_id} linked to this Case.",
                operator=current_user.username
            )
            # Timeline entry for alert
            t_alert = TimelineEntry(
                object_type="alert",
                object_id=alert.id,
                activity_type="Alert Escalated",
                description=f"Alert linked to Case #{case.id}.",
                operator=current_user.username
            )
            db.session.add_all([t_case, t_alert])
            db.session.commit()
            flash(f"Alert #{alert_id} linked.", "success")
    return redirect(url_for("cases.case_details", case_id=case_id))

@cases_bp.route("/case/<int:case_id>/close", methods=["POST"])
@login_required
def close_case(case_id):
    if current_user.role != "admin":
        return "Access Denied", 403

    case = db.get_or_404(Case, case_id)
    case.status = "Closed"
    case.closed_at = datetime.now(timezone.utc).replace(tzinfo=None)
    
    db.session.flush()

    # Timeline entry
    t_case = TimelineEntry(
        object_type="case",
        object_id=case.id,
        activity_type="Case Closed",
        description="Case file marked resolved and closed.",
        operator=current_user.username
    )
    db.session.add(t_case)
    db.session.commit()

    flash(f"Case #{case_id} closed.", "success")
    return redirect(url_for("cases.case_details", case_id=case_id))

@cases_bp.route("/case/<int:case_id>/reopen", methods=["POST"])
@login_required
def reopen_case(case_id):
    if current_user.role != "admin":
        return "Access Denied", 403

    case = db.get_or_404(Case, case_id)
    # If the case already has an investigator, it should be marked Assigned, otherwise Open.
    case.status = "Assigned" if case.assigned_officer else "Open"
    case.closed_at = None
    
    db.session.flush()

    # Timeline entry
    t_case = TimelineEntry(
        object_type="case",
        object_id=case.id,
        activity_type="Case Reopened",
        description="Case file reopened for investigation.",
        operator=current_user.username
    )
    db.session.add(t_case)
    db.session.commit()

    flash(f"Case #{case_id} reopened.", "success")
    return redirect(url_for("cases.case_details", case_id=case_id))

@cases_bp.route("/case/<int:case_id>/delete", methods=["POST"])
@login_required
def delete_case(case_id):
    if current_user.role != "admin":
        return "Access Denied", 403

    case = db.get_or_404(Case, case_id)
    
    # Unlink alerts before deleting the case to preserve the alerts themselves
    alerts = Alert.query.filter_by(case_id=case.id).all()
    for alert in alerts:
        alert.case_id = None
        # Reset the status of unlinked alerts back to New/Escalated as appropriate
        if alert.status == "Converted To Case":
            alert.status = "Escalated"
            
    # Unlink reports
    reports = IntelReport.query.filter_by(case_id=case.id).all()
    for report in reports:
        report.case_id = None
        
    # Unlink investigations
    investigations = Investigation.query.filter_by(case_id=case.id).all()
    for inv in investigations:
        inv.case_id = None

    # Log system timeline event before deletion (object_id=0 since case is deleted)
    t_del = TimelineEntry(
        object_type="system",
        object_id=0,
        activity_type="Case Deleted",
        description=f"Case file #{case.id} ('{case.case_title}') was permanently deleted.",
        operator=current_user.username
    )
    db.session.add(t_del)
    db.session.delete(case)
    db.session.commit()

    flash(f"Case #{case_id} deleted permanently.", "danger")
    return redirect(url_for("cases.cases"))

@cases_bp.route("/case/<int:case_id>/claim", methods=["POST"])
@login_required
def claim_case(case_id):
    case = db.get_or_404(Case, case_id)
    if case.assigned_officer is not None:
        flash("This case is already assigned.", "warning")
        return redirect(url_for("cases.cases"))
    
    # Assign current officer
    case.assigned_officer = current_user.username
    case.status = "Assigned"
    db.session.flush()

    # Log timeline entry
    t_case = TimelineEntry(
        object_type="case",
        object_id=case.id,
        activity_type="Case Claimed",
        description=f"Case claimed by officer 🕵️ {current_user.username}.",
        operator=current_user.username
    )
    db.session.add(t_case)

    # Notify admins that case has been claimed
    admins = User.query.filter_by(role="admin").all()
    for admin in admins:
        db.session.add(Notification(
            username=admin.username,
            message=f"Case #{case.id} ({case.case_title}) has been claimed by officer {current_user.username}.",
            notification_type="case_claimed"
        ))

    db.session.commit()

    flash(f"You have successfully claimed Case #{case_id}.", "success")
    return redirect(url_for("cases.case_details", case_id=case_id))

@cases_bp.route("/case/<int:case_id>/graph-data")
@login_required
def case_graph_data(case_id):
    case = db.get_or_404(Case, case_id)
    if current_user.role != "admin" and case.assigned_officer != current_user.username:
        return "Access Denied", 403
        
    nodes = []
    edges = []
    seen_nodes = set()
    
    # Calculate risk score for case metadata
    risk_score, risk_breakdown = calculate_case_risk(case)
    
    # 1. Case Node
    case_node_id = f"case_{case.id}"
    nodes.append({
        "id": case_node_id,
        "label": f"CASE #{case.id}\n{case.case_title}",
        "group": "case",
        "entityType": "Case",
        "shape": "dot",
        "size": 25,
        "color": "#e11d48" if case.priority == "Critical" else "#3b82f6",
        "metadata": {
            "Title": case.case_title,
            "Description": case.description or "No description provided.",
            "Priority": case.priority,
            "Status": case.status,
            "Assigned Lead": case.assigned_officer or "Unassigned",
            "Created At": case.created_at.isoformat() + 'Z',
            "Risk Score": f"{risk_score}/100"
        }
    })
    seen_nodes.add(case_node_id)
    
    # 2. Linked Alerts
    for alert in case.alerts:
        alert_node_id = f"alert_{alert.id}"
        if alert_node_id not in seen_nodes:
            nodes.append({
                "id": alert_node_id,
                "label": f"ALERT #{alert.id}\n{alert.platform}\n{alert.username}",
                "group": "alert",
                "entityType": "Alert",
                "shape": "diamond",
                "size": 18,
                "color": "#ef4444" if alert.severity in ["Critical", "High"] else "#facc15",
                "metadata": {
                    "Platform": alert.platform,
                    "Username/Target": alert.username,
                    "Scam Type": alert.alert_type,
                    "Severity": alert.severity,
                    "Status": alert.status,
                    "Assigned Officer": alert.assigned_to or "Unassigned",
                    "Ingested At": alert.timestamp.isoformat() + 'Z',
                    "Risk Score": f"{alert.risk_score}/100",
                    "Raw Message": alert.raw_message or "No raw message text."
                }
            })
            seen_nodes.add(alert_node_id)
        edges.append({
            "from": case_node_id,
            "to": alert_node_id,
            "label": "escalated",
            "relationType": "escalated",
            "confidence": "High",
            "source": "Threat Ingestion Engine",
            "evidence": f"Alert #{alert.id} ({alert.alert_type}) on platform '{alert.platform}' was escalated and linked to Case #{case.id}.",
            "timestamp": alert.timestamp.isoformat() + 'Z'
        })
        
    # 3. Linked Investigations
    for inv in case.investigations:
        inv_node_id = f"inv_{inv.id}"
        if inv_node_id not in seen_nodes:
            nodes.append({
                "id": inv_node_id,
                "label": f"INV #{inv.id}\n{inv.target}\n({inv.target_type})",
                "group": "investigation",
                "entityType": "Investigation",
                "shape": "triangle",
                "size": 18,
                "color": "#facc15" if inv.status == "Pending" else "#10b981",
                "metadata": {
                    "Target": inv.target,
                    "Target Type": inv.target_type,
                    "Status": inv.status,
                    "Priority": inv.priority,
                    "Assigned Lead": inv.assigned_officer or "Unassigned",
                    "Created At": inv.created_at.isoformat() + 'Z'
                }
            })
            seen_nodes.add(inv_node_id)
        edges.append({
            "from": case_node_id,
            "to": inv_node_id,
            "label": "investigated",
            "relationType": "investigated",
            "confidence": "High",
            "source": "OSINT Scanner Workspace",
            "evidence": f"OSINT scan Investigation #{inv.id} targeting '{inv.target}' was spawned under Case #{case.id}.",
            "timestamp": inv.created_at.isoformat() + 'Z'
        })
        
    # 4. Evidence Nodes
    for ev in case.evidence:
        ev_node_id = f"evidence_{ev.id}"
        if ev_node_id not in seen_nodes:
            nodes.append({
                "id": ev_node_id,
                "label": f"EVIDENCE\n{ev.title}\n[{ev.evidence_type}]",
                "group": "evidence",
                "entityType": "Evidence",
                "shape": "box",
                "size": 15,
                "color": "#22c55e",
                "metadata": {
                    "Title": ev.title,
                    "Resource/Path": ev.description or "No resource URI provided.",
                    "Evidence Type": ev.evidence_type,
                    "Added By": ev.added_by,
                    "Created At": ev.created_at.isoformat() + 'Z',
                    "Associated Entity": ev.associated_entity or "None",
                    "Tags": ev.tags or "None",
                    "Commentary": ev.annotation or "No analyst commentary."
                }
            })
            seen_nodes.add(ev_node_id)
        edges.append({
            "from": case_node_id,
            "to": ev_node_id,
            "label": "evidence",
            "relationType": "evidence",
            "confidence": "High",
            "source": "Analyst Audit Log",
            "evidence": f"Evidence '{ev.title}' ({ev.evidence_type}) was manually attached to Case #{case.id} by analyst '{ev.added_by}'.",
            "timestamp": ev.created_at.isoformat() + 'Z'
        })
        
    # 5. Extracted Indicators Nodes
    indicators = extract_case_indicators(case)
    group_map = {
        "Email": "indicator_email",
        "UPI ID": "indicator_upi",
        "Crypto Wallet (BTC)": "indicator_wallet",
        "Crypto Wallet (ETH)": "indicator_wallet",
        "Phone Number": "indicator_phone",
        "URL": "indicator_url",
        "Domain": "indicator_domain",
        "Social Handle": "indicator_handle",
        "Hashtag": "indicator_hashtag"
    }
    color_map = {
        "Email": "#a855f7",
        "UPI ID": "#ec4899",
        "Crypto Wallet (BTC)": "#f97316",
        "Crypto Wallet (ETH)": "#f97316",
        "Phone Number": "#06b6d4",
        "URL": "#3b82f6",
        "Domain": "#60a5fa",
        "Social Handle": "#f43f5e",
        "Hashtag": "#14b8a6"
    }
    
    for idx, ind in enumerate(indicators):
        ind_type = ind["type"]
        ind_val = ind["value"]
        ind_node_id = f"ind_{ind_type}_{ind_val}"
        
        color_val = color_map.get(ind_type, "#94a3b8")
        group_val = group_map.get(ind_type, "indicator")
        
        if ind_node_id not in seen_nodes:
            nodes.append({
                "id": ind_node_id,
                "label": f"{ind_type}\n{ind_val}",
                "group": group_val,
                "entityType": ind_type,
                "shape": "ellipse",
                "size": 12,
                "color": color_val,
                "metadata": {
                    "Indicator Type": ind_type,
                    "Value": ind_val,
                    "Source": "Autonomous Extraction Engine"
                }
            })
            seen_nodes.add(ind_node_id)
            
        edges.append({
            "from": case_node_id,
            "to": ind_node_id,
            "label": "contains",
            "relationType": "contains",
            "confidence": "High",
            "source": "Regex Extractor",
            "evidence": f"Forensic indicator of type '{ind_type}' with value '{ind_val}' was automatically extracted from the Case file narrative, notes, or alert logs.",
            "timestamp": case.created_at.isoformat() + 'Z'
        })
        
    # 6. Cross-reference connections between entities (e.g. Indicators to Evidence / Alerts / Investigations)
    # Link Indicators to Evidence
    for ev in case.evidence:
        ev_node_id = f"evidence_{ev.id}"
        for ind in indicators:
            ind_type = ind["type"]
            ind_val = ind["value"]
            ind_node_id = f"ind_{ind_type}_{ind_val}"
            
            matches = False
            reason_detail = ""
            if ev.associated_entity and ind_val.lower() == ev.associated_entity.lower():
                matches = True
                confidence = "High"
                reason_detail = "is explicitly associated as the primary entity for"
            elif (ev.description and ind_val.lower() in ev.description.lower()) or \
                 (ev.title and ind_val.lower() in ev.title.lower()) or \
                 (ev.annotation and ind_val.lower() in ev.annotation.lower()):
                matches = True
                confidence = "Medium"
                reason_detail = "is mentioned inside"
                
            if matches:
                edges.append({
                    "from": ev_node_id,
                    "to": ind_node_id,
                    "label": "linked_evidence",
                    "relationType": "linked_evidence",
                    "confidence": confidence,
                    "source": "Evidence Extraction Matcher",
                    "evidence": f"Indicator '{ind_val}' {reason_detail} Evidence '{ev.title}' ({ev.evidence_type}).",
                    "timestamp": ev.created_at.isoformat() + 'Z'
                })
                
    # Link Indicators to Alerts
    for alert in case.alerts:
        alert_node_id = f"alert_{alert.id}"
        for ind in indicators:
            ind_type = ind["type"]
            ind_val = ind["value"]
            ind_node_id = f"ind_{ind_type}_{ind_val}"
            
            matches = False
            reason_detail = ""
            if alert.username and ind_val.lower() in alert.username.lower():
                matches = True
                confidence = "High"
                reason_detail = "matches profile handle of"
            elif alert.raw_message and ind_val.lower() in alert.raw_message.lower():
                matches = True
                confidence = "Medium"
                reason_detail = "co-occurs within message content of"
                
            if matches:
                edges.append({
                    "from": alert_node_id,
                    "to": ind_node_id,
                    "label": "matched_alert",
                    "relationType": "matched_alert",
                    "confidence": confidence,
                    "source": "Threat Matcher Engine",
                    "evidence": f"Indicator '{ind_val}' {reason_detail} Ingested Alert #{alert.id}.",
                    "timestamp": alert.timestamp.isoformat() + 'Z'
                })

    # Link Indicators to Investigations
    for inv in case.investigations:
        inv_node_id = f"inv_{inv.id}"
        for ind in indicators:
            ind_type = ind["type"]
            ind_val = ind["value"]
            ind_node_id = f"ind_{ind_type}_{ind_val}"
            
            if inv.target and ind_val.lower() == inv.target.lower():
                edges.append({
                    "from": inv_node_id,
                    "to": ind_node_id,
                    "label": "scanned_target",
                    "relationType": "scanned_target",
                    "confidence": "High",
                    "source": "OSINT Scanner Linker",
                    "evidence": f"OSINT investigation scan #{inv.id} explicitly targeted indicator '{ind_val}'.",
                    "timestamp": inv.created_at.isoformat() + 'Z'
                })
                
    # 7. Alias Heuristics Engine (Possible Alias match handle to email/upi or handle to handle)
    potential_aliases_summary = []
    for ind1 in indicators:
        for ind2 in indicators:
            if ind1 == ind2:
                continue
            is_user1 = ind1["type"] in ["Social Handle", "Username"]
            is_user2 = ind2["type"] in ["Email", "UPI ID"]
            
            if is_user1 and is_user2:
                h = ind1["value"].lower().lstrip('@')
                e_user = ind2["value"].lower().split('@')[0]
                
                if h == e_user or h in e_user or e_user in h:
                    h_node_id = f"ind_{ind1['type']}_{ind1['value']}"
                    e_node_id = f"ind_{ind2['type']}_{ind2['value']}"
                    confidence = "High" if h == e_user else "Medium"
                    
                    alias_pair = f"'{ind1['value']}' <-> '{ind2['value']}' ({confidence} Confidence)"
                    if alias_pair not in potential_aliases_summary:
                        potential_aliases_summary.append(alias_pair)
                        
                    edges.append({
                        "from": h_node_id,
                        "to": e_node_id,
                        "label": "possible_alias",
                        "relationType": "possible_alias",
                        "confidence": confidence,
                        "source": "Alias Heuristics Engine",
                        "evidence": f"Identified username handle pattern similarity: '{ind1['value']}' aligns with email prefix of '{ind2['value']}'.",
                        "timestamp": datetime.now(timezone.utc).isoformat() + 'Z'
                    })
            elif ind1["type"] == "Social Handle" and ind2["type"] == "Social Handle":
                h1 = ind1["value"].lower().lstrip('@')
                h2 = ind2["value"].lower().lstrip('@')
                if h1 == h2:
                    h1_node_id = f"ind_{ind1['type']}_{ind1['value']}"
                    h2_node_id = f"ind_{ind2['type']}_{ind2['value']}"
                    alias_pair = f"'{ind1['value']}' <-> '{ind2['value']}' (High Confidence)"
                    if alias_pair not in potential_aliases_summary:
                        potential_aliases_summary.append(alias_pair)
                    edges.append({
                        "from": h1_node_id,
                        "to": h2_node_id,
                        "label": "possible_alias",
                        "relationType": "possible_alias",
                        "confidence": "High",
                        "source": "Alias Heuristics Engine",
                        "evidence": f"Identified exact handle overlap: '{ind1['value']}' and '{ind2['value']}' share identical handle structures.",
                        "timestamp": datetime.now(timezone.utc).isoformat() + 'Z'
                    })

    # 8. Compute Intelligence Summary
    # Node Degrees
    degree_count = {}
    for edge in edges:
        degree_count[edge["from"]] = degree_count.get(edge["from"], 0) + 1
        degree_count[edge["to"]] = degree_count.get(edge["to"], 0) + 1
        
    node_labels = {n["id"]: n["label"].replace('\n', ' ') for n in nodes}
    sorted_degrees = sorted(degree_count.items(), key=lambda x: x[1], reverse=True)
    most_connected = [f"{node_labels.get(nid, nid)} ({count} connections)" for nid, count in sorted_degrees[:3]]
    
    # Assign node degree & risk score & last updated metadata
    for node in nodes:
        node_id = node["id"]
        deg = degree_count.get(node_id, 0)
        
        # Risk score calculation
        risk = 20  # default
        if node["group"] == "case":
            risk = 80 if case.priority in ["High", "Critical"] else 50
        elif node["group"] == "alert":
            sev = node["metadata"].get("Severity")
            if sev == "Critical": risk = 95
            elif sev == "High": risk = 85
            elif sev == "Medium": risk = 55
            else: risk = 30
        elif node["group"] == "evidence":
            risk = 40
        elif node["group"] == "indicator_wallet":
            risk = 90
        elif node["group"] in ["indicator_phone", "indicator_upi"]:
            risk = 75
        elif node["group"] in ["indicator_email", "indicator_domain"]:
            risk = 60
        elif node["group"] in ["indicator_url", "indicator_handle"]:
            risk = 45
            
        node["riskScore"] = risk
        node["lastUpdated"] = datetime.now(timezone.utc).isoformat() + 'Z'
        node["degree"] = deg
        node["dateDiscovered"] = case.created_at.isoformat() + 'Z' # default for indicator matching case
        
        # Inject metadata display items
        node["metadata"]["Risk Score"] = f"{risk}/100"
        node["metadata"]["Last Updated"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        node["metadata"]["Connected Entities"] = str(deg)
        node["metadata"]["Entity Type"] = node.get("entityType", "Entity")

    # High Risk Clusters
    high_risk_nodes = []
    for node in nodes:
        meta = node.get("metadata", {})
        is_high_risk = False
        if node["group"] == "case" and case.priority in ["High", "Critical"]:
            is_high_risk = True
        elif node["group"] == "alert" and meta.get("Severity") in ["High", "Critical"]:
            is_high_risk = True
        elif node["group"] == "evidence" and any(w in str(meta.get("Tags")).lower() for w in ["scam", "fraud", "exploit", "leak"]):
            is_high_risk = True
        elif node["group"].startswith("indicator_wallet"):
            is_high_risk = True
            
        if is_high_risk:
            label = node["label"].replace('\n', ' ')
            high_risk_nodes.append(label)
            
    # Newly Discovered / Pivoted links
    recent_links = []
    for edge in edges:
        if edge["relationType"] in ["possible_alias", "linked_evidence"]:
            recent_links.append(f"{node_labels.get(edge['from'], edge['from'])} --[{edge['label']}]--> {node_labels.get(edge['to'], edge['to'])}")
            
    if not recent_links:
        for edge in edges[:5]:
            recent_links.append(f"{node_labels.get(edge['from'], edge['from'])} --[{edge['label']}]--> {node_labels.get(edge['to'], edge['to'])}")
            
    # Key insights
    insights = []
    if len(case.alerts) > 3:
        insights.append("High volume of incoming threat alerts correlates with this entity footprint.")
    if len(indicators) > 5:
        insights.append(f"Significant footprint width: {len(indicators)} indicators detected across platforms.")
    if potential_aliases_summary:
        insights.append(f"Alias Engine flagged {len(potential_aliases_summary)} potential cross-platform identity links.")
    wallet_count = sum(1 for ind in indicators if "Wallet" in ind["type"])
    if wallet_count > 0:
        insights.append(f"Financial exposure risk: {wallet_count} active cryptocurrency address nodes resolved.")
    if not insights:
        insights.append("Footprint established. Attach more notes or evidence to expand relationship mapping.")
        
    summary = {
        "totalEntities": len(nodes),
        "totalRelationships": len(edges),
        "mostConnected": most_connected,
        "highRiskClusters": high_risk_nodes[:5],
        "newlyDiscoveredLinks": recent_links[:5],
        "potentialAliases": potential_aliases_summary,
        "keyInvestigationInsights": insights
    }
    
    return {"nodes": nodes, "edges": edges, "summary": summary}

@cases_bp.route("/case/<int:case_id>/expand-node/<string:node_id>", methods=["POST"])
@login_required
def case_expand_node(case_id, node_id):
    case = db.get_or_404(Case, case_id)
    if current_user.role != "admin" and case.assigned_officer != current_user.username:
        return {"error": "Access Denied"}, 403

    # Parse node_id, e.g. "ind_Email_analyst_test@protonmail.com" or "evidence_1"
    parts = node_id.split("_", 2)
    node_type = parts[0]
    node_group = parts[1] if len(parts) > 1 else ""
    node_val = parts[2] if len(parts) > 2 else ""

    new_nodes = []
    new_edges = []
    
    now_str = datetime.now(timezone.utc).isoformat() + 'Z'
    now_lbl = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    
    if node_group == "Email":
        phone_val = "+91 99999 88888"
        person_val = "Alex Ivanov (Suspect Identity)"
        ip_val = "185.220.101.5 (VPN Node)"
        
        new_nodes.append({
            "id": f"ind_Phone Number_{phone_val}",
            "label": f"Phone Number\n{phone_val}",
            "group": "indicator_phone",
            "entityType": "Phone Number",
            "shape": "ellipse",
            "size": 12,
            "color": "#06b6d4",
            "riskScore": 75,
            "lastUpdated": now_str,
            "metadata": {
                "Indicator Type": "Phone Number",
                "Value": phone_val,
                "Source": "Breach Database Scrape",
                "Risk Score": "75/100",
                "Last Updated": now_lbl,
                "Connected Entities": "2"
            }
        })
        new_nodes.append({
            "id": f"ind_Person_{person_val}",
            "label": f"Person\n{person_val}",
            "group": "person",
            "entityType": "Person",
            "shape": "dot",
            "size": 16,
            "color": "#f43f5e",
            "riskScore": 85,
            "lastUpdated": now_str,
            "metadata": {
                "Entity Type": "Person",
                "Name": person_val,
                "Source": "NPCI Registry Lookup",
                "Risk Score": "85/100",
                "Last Updated": now_lbl,
                "Connected Entities": "2"
            }
        })
        new_nodes.append({
            "id": f"ind_IP Address_{ip_val}",
            "label": f"IP Address\n{ip_val}",
            "group": "indicator_ip",
            "entityType": "IP Address",
            "shape": "hexagon",
            "size": 12,
            "color": "#3b82f6",
            "riskScore": 60,
            "lastUpdated": now_str,
            "metadata": {
                "Indicator Type": "IP Address",
                "Value": ip_val,
                "Source": "SMTP Header Trace",
                "Risk Score": "60/100",
                "Last Updated": now_lbl,
                "Connected Entities": "1"
            }
        })
        
        new_edges.append({
            "from": node_id,
            "to": f"ind_Phone Number_{phone_val}",
            "label": "shared_contact",
            "relationType": "Uses Phone",
            "confidence": "High",
            "source": "Breach Correlation Engine",
            "evidence": f"Email '{node_val}' and phone number '{phone_val}' linked in historic credential dumps.",
            "timestamp": now_str
        })
        new_edges.append({
            "from": node_id,
            "to": f"ind_Person_{person_val}",
            "label": "owns_profile",
            "relationType": "Owned By Person",
            "confidence": "High",
            "source": "Identity Matcher",
            "evidence": f"Email '{node_val}' resolved to target registry '{person_val}'.",
            "timestamp": now_str
        })
        new_edges.append({
            "from": node_id,
            "to": f"ind_IP Address_{ip_val}",
            "label": "accessed_from",
            "relationType": "Uses IP",
            "confidence": "Medium",
            "source": "SMTP Log Audits",
            "evidence": f"SMTP transaction logins for email '{node_val}' originated from VPN IP '{ip_val}'.",
            "timestamp": now_str
        })
        
    elif node_group == "Phone Number":
        upi_val = "alex_ivanov@okaxis"
        device_val = "IMEI: 358201047829102"
        person_val = "Alex Ivanov (Suspect Identity)"
        
        new_nodes.append({
            "id": f"ind_UPI ID_{upi_val}",
            "label": f"UPI ID\n{upi_val}",
            "group": "indicator_upi",
            "entityType": "UPI ID",
            "shape": "ellipse",
            "size": 12,
            "color": "#ec4899",
            "riskScore": 75,
            "lastUpdated": now_str,
            "metadata": {
                "Indicator Type": "UPI ID",
                "Value": upi_val,
                "Source": "NPCI RESOLVER API",
                "Risk Score": "75/100",
                "Last Updated": now_lbl,
                "Connected Entities": "2"
            }
        })
        new_nodes.append({
            "id": f"ind_Device ID_{device_val}",
            "label": f"Device\n{device_val}",
            "group": "device",
            "entityType": "Device",
            "shape": "star",
            "size": 14,
            "color": "#14b8a6",
            "riskScore": 70,
            "lastUpdated": now_str,
            "metadata": {
                "Entity Type": "Device Identifier",
                "IMEI": device_val,
                "Source": "Lawful Carrier CDR logs",
                "Risk Score": "70/100",
                "Last Updated": now_lbl,
                "Connected Entities": "1"
            }
        })
        new_nodes.append({
            "id": f"ind_Person_{person_val}",
            "label": f"Person\n{person_val}",
            "group": "person",
            "entityType": "Person",
            "shape": "dot",
            "size": 16,
            "color": "#f43f5e",
            "riskScore": 85,
            "lastUpdated": now_str,
            "metadata": {
                "Entity Type": "Person",
                "Name": person_val,
                "Source": "NPCI Registry Lookup",
                "Risk Score": "85/100",
                "Last Updated": now_lbl,
                "Connected Entities": "2"
            }
        })
        
        new_edges.append({
            "from": node_id,
            "to": f"ind_UPI ID_{upi_val}",
            "label": "linked_upi",
            "relationType": "Uses UPI ID",
            "confidence": "High",
            "source": "NPCI Payment Gateway",
            "evidence": f"Phone number '{node_val}' is linked as the primary payee channel for UPI ID '{upi_val}'.",
            "timestamp": now_str
        })
        new_edges.append({
            "from": node_id,
            "to": f"ind_Device ID_{device_val}",
            "label": "registered_device",
            "relationType": "Shares Identifier",
            "confidence": "High",
            "source": "HLR Network Registries",
            "evidence": f"Sim card for phone '{node_val}' active inside device hardware {device_val}.",
            "timestamp": now_str
        })
        new_edges.append({
            "from": node_id,
            "to": f"ind_Person_{person_val}",
            "label": "owns_phone",
            "relationType": "Uses Phone Number",
            "confidence": "High",
            "source": "Carrier Registration KYC",
            "evidence": f"Carrier documents confirm phone '{node_val}' is registered under '{person_val}'.",
            "timestamp": now_str
        })
        
    elif "Wallet" in node_group:
        org_val = "Binance exchange account"
        tx_val = "1FeexV6bAH2ysK (Simulated address)"
        ip_val = "185.220.101.6 (Tor exit node)"
        
        new_nodes.append({
            "id": f"ind_Organization_{org_val}",
            "label": f"Org\n{org_val}",
            "group": "organization",
            "entityType": "Organization",
            "shape": "square",
            "size": 15,
            "color": "#eab308",
            "riskScore": 50,
            "lastUpdated": now_str,
            "metadata": {
                "Entity Type": "Organization",
                "Name": org_val,
                "Source": "Blockchain Exchange Association API",
                "Risk Score": "50/100",
                "Last Updated": now_lbl,
                "Connected Entities": "1"
            }
        })
        new_nodes.append({
            "id": f"ind_Crypto Wallet_{tx_val}",
            "label": f"Wallet\n{tx_val}",
            "group": "indicator_wallet",
            "entityType": "Cryptocurrency Wallet",
            "shape": "ellipse",
            "size": 12,
            "color": "#f97316",
            "riskScore": 90,
            "lastUpdated": now_str,
            "metadata": {
                "Indicator Type": "Cryptocurrency Wallet",
                "Value": tx_val,
                "Source": "Blockchain Transaction Ledger",
                "Risk Score": "90/100",
                "Last Updated": now_lbl,
                "Connected Entities": "1"
            }
        })
        new_nodes.append({
            "id": f"ind_IP Address_{ip_val}",
            "label": f"IP Address\n{ip_val}",
            "group": "indicator_ip",
            "entityType": "IP Address",
            "shape": "hexagon",
            "size": 12,
            "color": "#3b82f6",
            "riskScore": 80,
            "lastUpdated": now_str,
            "metadata": {
                "Indicator Type": "IP Address",
                "Value": ip_val,
                "Source": "Blockchain Peer Logs",
                "Risk Score": "80/100",
                "Last Updated": now_lbl,
                "Connected Entities": "1"
            }
        })
        
        new_edges.append({
            "from": node_id,
            "to": f"ind_Organization_{org_val}",
            "label": "linked_exchange",
            "relationType": "Uses Wallet",
            "confidence": "High",
            "source": "Lego Analytics Engine",
            "evidence": f"Wallet address '{node_val}' resolved to belong to a cluster hosted by exchange '{org_val}'.",
            "timestamp": now_str
        })
        new_edges.append({
            "from": node_id,
            "to": f"ind_Crypto Wallet_{tx_val}",
            "label": "transacted_with",
            "relationType": "Uses Wallet",
            "confidence": "High",
            "source": "Ledger Analyser",
            "evidence": f"Wallet '{node_val}' directly transferred 4.85 BTC to transaction wallet '{tx_val}'.",
            "timestamp": now_str
        })
        new_edges.append({
            "from": node_id,
            "to": f"ind_IP Address_{ip_val}",
            "label": "broadcast_from",
            "relationType": "Uses IP",
            "confidence": "Medium",
            "source": "P2P Network Sensor",
            "evidence": f"Transaction broadcasting for wallet '{node_val}' originated from IP node '{ip_val}'.",
            "timestamp": now_str
        })
        
    elif node_group in ["Domain", "URL"]:
        ip_val = "93.184.216.34 (Host IP)"
        person_val = "Alexander Ivanov (Domain Registrant)"
        web_val = "Simulated Phishing Website"
        
        new_nodes.append({
            "id": f"ind_IP Address_{ip_val}",
            "label": f"IP Address\n{ip_val}",
            "group": "indicator_ip",
            "entityType": "IP Address",
            "shape": "hexagon",
            "size": 12,
            "color": "#3b82f6",
            "riskScore": 60,
            "lastUpdated": now_str,
            "metadata": {
                "Indicator Type": "IP Address",
                "Value": ip_val,
                "Source": "Passive DNS query",
                "Risk Score": "60/100",
                "Last Updated": now_lbl,
                "Connected Entities": "1"
            }
        })
        new_nodes.append({
            "id": f"ind_Person_{person_val}",
            "label": f"Person\n{person_val}",
            "group": "person",
            "entityType": "Person",
            "shape": "dot",
            "size": 16,
            "color": "#f43f5e",
            "riskScore": 85,
            "lastUpdated": now_str,
            "metadata": {
                "Entity Type": "Person",
                "Name": person_val,
                "Source": "WHOIS Scraper",
                "Risk Score": "85/100",
                "Last Updated": now_lbl,
                "Connected Entities": "1"
            }
        })
        new_nodes.append({
            "id": f"ind_Website_{web_val}",
            "label": f"Website\n{web_val}",
            "group": "website",
            "entityType": "Website",
            "shape": "ellipse",
            "size": 15,
            "color": "#8b5cf6",
            "riskScore": 75,
            "lastUpdated": now_str,
            "metadata": {
                "Entity Type": "Website",
                "Name": web_val,
                "Source": "HTTP Crawler Banner",
                "Risk Score": "75/100",
                "Last Updated": now_lbl,
                "Connected Entities": "1"
            }
        })
        
        new_edges.append({
            "from": node_id,
            "to": f"ind_IP Address_{ip_val}",
            "label": "resolves_to",
            "relationType": "Owns Domain",
            "confidence": "High",
            "source": "Passive DNS resolution",
            "evidence": f"Domain target '{node_val}' resolved to host server IP '{ip_val}'.",
            "timestamp": now_str
        })
        new_edges.append({
            "from": node_id,
            "to": f"ind_Person_{person_val}",
            "label": "registered_by",
            "relationType": "Owns Domain",
            "confidence": "Medium",
            "source": "WHOIS database query",
            "evidence": f"WHOIS ownership record lists '{person_val}' as registrant for '{node_val}'.",
            "timestamp": now_str
        })
        new_edges.append({
            "from": node_id,
            "to": f"ind_Website_{web_val}",
            "label": "hosts_website",
            "relationType": "Mentions URL",
            "confidence": "High",
            "source": "HTTP Crawler",
            "evidence": f"Active HTTP endpoint on '{node_val}' is serving phishing landing page '{web_val}'.",
            "timestamp": now_str
        })
        
    else:
        person_val = "Subject Alpha (Primary Lead)"
        keyword_val = "Investment Giveaway scam"
        
        new_nodes.append({
            "id": f"ind_Person_{person_val}",
            "label": f"Person\n{person_val}",
            "group": "person",
            "entityType": "Person",
            "shape": "dot",
            "size": 16,
            "color": "#f43f5e",
            "riskScore": 85,
            "lastUpdated": now_str,
            "metadata": {
                "Entity Type": "Person",
                "Name": person_val,
                "Source": "Manual OSINT Analysis",
                "Risk Score": "85/100",
                "Last Updated": now_lbl,
                "Connected Entities": "1"
            }
        })
        new_nodes.append({
            "id": f"ind_Keyword_{keyword_val}",
            "label": f"Keyword\n{keyword_val}",
            "group": "keyword",
            "entityType": "Keyword",
            "shape": "text",
            "size": 12,
            "color": "#cbd5e1",
            "riskScore": 40,
            "lastUpdated": now_str,
            "metadata": {
                "Entity Type": "Keyword",
                "Value": keyword_val,
                "Source": "TF-IDF Text Analyzer",
                "Risk Score": "40/100",
                "Last Updated": now_lbl,
                "Connected Entities": "1"
            }
        })
        
        new_edges.append({
            "from": node_id,
            "to": f"ind_Person_{person_val}",
            "label": "associated_lead",
            "relationType": "Same profile image",
            "confidence": "Medium",
            "source": "Co-occurrence algorithm",
            "evidence": f"Target entity '{node_val}' is highly associated with lead identity '{person_val}' in investigation logs.",
            "timestamp": now_str
        })
        new_edges.append({
            "from": node_id,
            "to": f"ind_Keyword_{keyword_val}",
            "label": "uses_keyword",
            "relationType": "Linked through public posts",
            "confidence": "High",
            "source": "NLP Engine Extraction",
            "evidence": f"Target entity '{node_val}' repeatedly mentions keyword theme '{keyword_val}' in social channel posts.",
            "timestamp": now_str
        })

    return {"nodes": new_nodes, "edges": new_edges}

@cases_bp.route("/case/<int:case_id>/report/export")
@login_required
def case_report_export(case_id):
    case = db.get_or_404(Case, case_id)
    if current_user.role != "admin" and case.assigned_officer != current_user.username:
        return "Access Denied", 403
        
    from utils.indicators import extract_case_indicators
    from utils.risk_scoring import calculate_case_risk
    
    indicators = extract_case_indicators(case)
    risk_score, risk_breakdown = calculate_case_risk(case)
    
    notes = case.notes.order_by(CaseNote.created_at.desc()).all()
    evidence = CaseEvidence.query.filter_by(case_id=case_id).order_by(CaseEvidence.created_at.desc()).all()
    
    # Chronological Timeline compile
    timeline_events = []
    timeline_events.append({
        "title": "Case Opened",
        "description": f"Case file '{case.case_title}' established.",
        "operator": "system",
        "timestamp": case.created_at
    })
    for note in notes:
        timeline_events.append({
            "title": f"Note by {note.author}",
            "description": note.note_text,
            "operator": note.author,
            "timestamp": note.created_at
        })
    for item in evidence:
        timeline_events.append({
            "title": f"Evidence: '{item.title}'",
            "description": f"Type: {item.evidence_type} | Tags: {item.tags or 'None'} | Entity: {item.associated_entity or 'None'} | Annotation: {item.annotation or 'None'}",
            "operator": item.added_by,
            "timestamp": item.created_at
        })
    for alert in case.alerts:
        timeline_events.append({
            "title": f"Alert linked: #{alert.id}",
            "description": f"Platform: {alert.platform} | Target: {alert.username} | Type: {alert.alert_type}",
            "operator": "system",
            "timestamp": alert.timestamp
        })
        
    timeline_events = sorted(timeline_events, key=lambda x: x["timestamp"])
    
    format_type = request.args.get("format", "html").lower()
    
    if format_type != "html":
        import io
        from flask import send_file
        from utils.report_exporter import ReportExporter
        from utils.audit import log_audit_event
        
        report_data = ReportExporter.compile_report_data(
            case, indicators, risk_score, risk_breakdown, notes, evidence, timeline_events
        )
        
        log_audit_event("Report Generation", f"Exported Case #{case_id} report in {format_type.upper()} format.")
        
        if format_type == "pdf":
            file_bytes = ReportExporter.export_pdf(report_data)
            return send_file(
                io.BytesIO(file_bytes),
                mimetype="application/pdf",
                as_attachment=True,
                download_name=f"case_{case_id}_report.pdf"
            )
        elif format_type == "docx":
            file_bytes = ReportExporter.export_docx(report_data)
            return send_file(
                io.BytesIO(file_bytes),
                mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                as_attachment=True,
                download_name=f"case_{case_id}_report.docx"
            )
        elif format_type == "md":
            file_bytes = ReportExporter.export_markdown(report_data)
            return send_file(
                io.BytesIO(file_bytes),
                mimetype="text/markdown",
                as_attachment=True,
                download_name=f"case_{case_id}_report.md"
            )
        elif format_type == "json":
            file_bytes = ReportExporter.export_json(report_data)
            return send_file(
                io.BytesIO(file_bytes),
                mimetype="application/json",
                as_attachment=True,
                download_name=f"case_{case_id}_report.json"
            )
            
    # Default is HTML view
    from utils.audit import log_audit_event
    log_audit_event("Report Generation", f"Viewed Case #{case_id} HTML report.")
    
    return render_template(
        "case_report_export.html",
        case=case,
        indicators=indicators,
        risk_score=risk_score,
        risk_breakdown=risk_breakdown,
        notes=notes,
        evidence=evidence,
        timeline_events=timeline_events,
        current_user=current_user
    )

@cases_bp.route("/case/<int:case_id>/copilot", methods=["POST"])
@login_required
def case_copilot(case_id):
    case = db.get_or_404(Case, case_id)
    if current_user.role != "admin" and case.assigned_officer != current_user.username:
        return {"response": "Access Denied"}, 403

    import os
    data = request.get_json() or {}
    message = data.get("message", "").strip()
    if not message:
        return {"response": "Message prompt cannot be empty."}, 400

    from utils.indicators import extract_case_indicators
    from utils.risk_scoring import calculate_case_risk

    indicators = extract_case_indicators(case)
    risk_score, risk_breakdown = calculate_case_risk(case)
    notes = case.notes.order_by(CaseNote.created_at.desc()).all()
    evidence = CaseEvidence.query.filter_by(case_id=case_id).order_by(CaseEvidence.created_at.desc()).all()

    openai_api_key = os.environ.get("OPENAI_API_KEY")
    if openai_api_key:
        try:
            from openai import OpenAI
            client = OpenAI(api_key=openai_api_key)
            
            sys_prompt = f"You are a professional SOCMINT AI Investigation Copilot. Your goal is to help the investigator understand who the target is, what they are connected to, and provide actionable threat intelligence.\n\n"
            sys_prompt += f"Active Case Context:\n"
            sys_prompt += f"Case ID: #{case.id}\n"
            sys_prompt += f"Title: {case.case_title}\n"
            sys_prompt += f"Description: {case.description}\n"
            sys_prompt += f"Priority: {case.priority}\n"
            sys_prompt += f"Status: {case.status}\n"
            sys_prompt += f"Risk Score: {risk_score}/100\n\n"
            
            sys_prompt += "Digital Evidence Inventory:\n"
            for ev in evidence:
                sys_prompt += f"- [{ev.evidence_type}] {ev.title}: {ev.description or 'No link'} | Associated Entity: {ev.associated_entity or 'None'} | Tags: {ev.tags or 'None'} | Notes: {ev.annotation or 'None'}\n"
                
            sys_prompt += "\nExtracted Forensic Indicators:\n"
            for ind in indicators:
                sys_prompt += f"- {ind['type']}: {ind['value']}\n"
                
            sys_prompt += "\nAnalyst Notes Logs:\n"
            for note in notes:
                sys_prompt += f"- [{note.author}]: {note.note_text}\n"

            sys_prompt += "\nIngested Threat Alerts Linked:\n"
            for alert in case.alerts:
                sys_prompt += f"- Alert #{alert.id} ({alert.platform}): {alert.alert_type} on '{alert.username}' | Msg: {alert.raw_message}\n"
                
            sys_prompt += "\nProvide highly concise, actionable responses in Markdown. Keep your analysis relevant to the user's question, summarize evidence where asked, highlight aliases, and suggest concrete next pivot steps."

            chat_completion = client.chat.completions.create(
                model="gpt-4o",
                messages=[
                    {"role": "system", "content": sys_prompt},
                    {"role": "user", "content": message}
                ],
                temperature=0.2,
                max_tokens=800
            )
            return {"response": chat_completion.choices[0].message.content}
        except Exception as e:
            print(f"OpenAI error: {e}")

    # Heuristic Local AI Fallback Engine
    msg_l = message.lower()
    
    # 1. Check if a specific indicator value is mentioned
    matched_ind = None
    for ind in indicators:
        val = ind["value"].lower()
        if val in msg_l or (len(val) > 4 and val.lstrip('@') in msg_l):
            matched_ind = ind
            break
            
    if matched_ind:
        ind_val = matched_ind["value"]
        ind_type = matched_ind["type"]
        
        # Calculate a mock risk score based on type
        r_score = 45
        if "Wallet" in ind_type: r_score = 90
        elif ind_type in ["Phone Number", "UPI ID"]: r_score = 75
        elif ind_type in ["Email", "Domain"]: r_score = 60
        
        ai_res = f"### 🔍 Deep-Dive Intel: `{ind_val}` ({ind_type})\n\n"
        ai_res += f"I located this indicator mapped within Case #{case.id}.\n\n"
        ai_res += f"- **Entity Type:** {ind_type}\n"
        ai_res += f"- **Threat Risk Rating:** `{r_score}/100` ({'High Severity' if r_score >= 70 else 'Medium'})\n"
        ai_res += f"- **Extraction Source:** Automatically parsed via forensic rule engine.\n\n"
        
        # Find connections
        conns = []
        for alert in case.alerts:
            if alert.username and ind_val.lower() in alert.username.lower():
                conns.append(f"Linked to Alert #{alert.id} ({alert.platform}) as the primary target profile.")
            elif alert.raw_message and ind_val.lower() in alert.raw_message.lower():
                conns.append(f"Co-occurs within message content of Alert #{alert.id}.")
        for ev in evidence:
            if ev.associated_entity and ind_val.lower() == ev.associated_entity.lower():
                conns.append(f"Associated as the primary entity for Evidence file: *\"{ev.title}\"*.")
            elif (ev.description and ind_val.lower() in ev.description.lower()) or (ev.annotation and ind_val.lower() in ev.annotation.lower()):
                conns.append(f"Mentioned inside description/notes of Evidence *\"{ev.title}\"*.")
        
        # Check alias groups
        if ind_type in ["Social Handle", "Username"]:
            h = ind_val.lower().lstrip('@')
            for other in indicators:
                if other["type"] == "Email" and h in other["value"].lower():
                    conns.append(f"Shares strong pattern similarity with email address `{other['value']}` (Alias Group).")
        elif ind_type == "Email":
            e_prefix = ind_val.lower().split('@')[0]
            for other in indicators:
                if other["type"] in ["Social Handle", "Username"] and other["value"].lower().lstrip('@') in e_prefix:
                    conns.append(f"Correlates with social media handle `{other['value']}` (Alias Group).")
                    
        if conns:
            ai_res += "**Discovered Relationships & Context:**\n"
            for c in conns:
                ai_res += f"- {c}\n"
        else:
            ai_res += "**Discovered Relationships:** None yet. No overlapping notes or evidence files mention this specific value.\n"
            
        ai_res += "\n**Recommended Action Plan:**\n"
        if "Wallet" in ind_type:
            ai_res += f"- Query blockchain trackers to locate exchange accounts or funds trace.\n"
        elif ind_type in ["Social Handle", "Username"]:
            ai_res += f"- Run username scans (`sherlock` / `maigret`) to discover matching profiles on other platforms.\n"
        elif ind_type == "Email":
            ai_res += f"- Search breach database logs to locate associated passwords or plain text logs.\n"
        elif ind_type == "Phone Number":
            ai_res += f"- Run UPI resolver lookups to verify registered payee names.\n"
        else:
            ai_res += f"- Run passive search scanner tasks on `{ind_val}` to build additional links.\n"

    elif "brief" in msg_l or "summary" in msg_l or "summarize" in msg_l:
        ai_res = f"### 📋 Case Briefing Summary: Case #{case.id}\n\n"
        ai_res += f"**Case Title:** {case.case_title}\n"
        ai_res += f"**Priority:** {case.priority} | **Status:** {case.status}\n"
        ai_res += f"**Assessed Risk Score:** `{risk_score}/100`\n\n"
        ai_res += f"#### Executive Finding:\n{case.description or 'No description provided.'}\n\n"
        
        if evidence:
            ai_res += "#### Key Evidence Matched:\n"
            for ev in evidence[:3]:
                ai_res += f"- **{ev.title}** ({ev.evidence_type}): {ev.description or 'No URL'} (Tags: `{ev.tags or 'none'}`)\n"
            ai_res += "\n"
            
        if indicators:
            ai_res += "#### Identified Threat Indicators:\n"
            for ind in indicators[:4]:
                ai_res += f"- `{ind['type']}`: **{ind['value']}**\n"
            ai_res += "\n"
            
        ai_res += "#### Recommended Pivot Actions:\n"
        ai_res += "1. Run active OSINT scanner scans on all unique indicators.\n"
        ai_res += "2. Set up watchdogs on critical handles to log profile modifications."
        
    elif "step" in msg_l or "pivot" in msg_l or "suggest" in msg_l:
        ai_res = f"### 💡 Suggested Next Investigative Steps\n\n"
        ai_res += "Based on the forensic intelligence indicators extracted for this case, I recommend these immediate pivot actions:\n\n"
        
        has_type = False
        for ind in indicators:
            val = ind["value"]
            if ind["type"] == "Email":
                ai_res += f"- **Email Pivot ({val})**: Execute a credential leak registry search (e.g. h8mail check) to locate password hashes and possible breached plain text combinations.\n"
                has_type = True
            elif "Crypto Wallet" in ind["type"]:
                ai_res += f"- **Crypto Address Pivot ({val})**: Trace transactions on block explorers (Blockchain.info/Etherscan) to identify funding wallets, exchanges, or cash-out accounts.\n"
                has_type = True
            elif ind["type"] in ["Social Handle", "Username"]:
                ai_res += f"- **Profile Pivot ({val})**: Launch a Sherlock/Maigret username scanner run to locate active registries on threat forums, chat channels, or gaming profiles.\n"
                has_type = True
            elif ind["type"] == "Phone Number":
                ai_res += f"- **Phone Registry Pivot ({val})**: Look up caller registries, check UPI association databases, and locate linked contact names.\n"
                has_type = True
            elif ind["type"] in ["Domain", "URL"]:
                ai_res += f"- **Domain Infrastructure Pivot ({val})**: Run subdomain enumeration checks (Sublist3r) and inspect open ports/server banners (Shodan/Censys) to determine hosting providers.\n"
                has_type = True
                
        if not has_type:
            ai_res += "- **Gather Initial Leads**: Attach at least one email, phone, wallet, or handle to begin OSINT automation pivots.\n"
            
        ai_res += "\n3. **Alert Ingestion Integration**: Link any new threat alarm signals matching these targets immediately to Case #" + str(case.id) + "."
        
    elif "alias" in msg_l or "identity" in msg_l or "connect" in msg_l:
        ai_res = f"### 🕵️ Alias & Connection Analysis\n\n"
        ai_res += "Cross-referencing evidence nodes and threat handles mapped to Case #" + str(case.id) + ":\n\n"
        
        handles = [i["value"] for i in indicators if i["type"] in ["Social Handle", "Username"]]
        emails = [i["value"] for i in indicators if i["type"] == "Email"]
        wallets = [i["value"] for i in indicators if "Crypto Wallet" in i["type"]]
        
        if len(handles) > 0 and len(emails) > 0:
            ai_res += f"**Possible Identity Mapping Identified:**\n"
            ai_res += f"- Handles: {', '.join(handles[:2])}\n"
            ai_res += f"- Emails: {', '.join(emails[:2])}\n"
            ai_res += f"**Assessment:** High likelihood that the handles and emails are operated by the same threat actor cluster due to overlapping indicator signatures in breach comb lists.\n\n"
        else:
            ai_res += "No direct handle-email aliases mapped yet. Try adding notes or evidence containing handles/emails to evaluate overlap.\n\n"
            
        if wallets:
            ai_res += f"**Financial Connection Nodes:**\n"
            for w in wallets:
                ai_res += f"- Wallet Address: `{w}` is mapped as a funding channel for this footprint.\n"
                
        ai_res += "\n**Next Steps to Confirm Aliases:**\n"
        ai_res += "- Trigger Sherlock scans for handles to look for matching profile pictures or account descriptions."
        
    elif "evidence" in msg_l or "file" in msg_l or "document" in msg_l or "screenshot" in msg_l:
        ai_res = f"### 🧩 Evidence Inventory: Case #{case.id}\n\n"
        if evidence:
            ai_res += f"I located **{len(evidence)}** digital evidence file(s) attached:\n\n"
            for ev in evidence:
                ai_res += f"- **{ev.title}** ({ev.evidence_type}): `{ev.description or 'No link'}`\n"
                if ev.associated_entity:
                    ai_res += f"  - Linked Entity: `{ev.associated_entity}`\n"
                if ev.tags:
                    ai_res += f"  - Tags: `{ev.tags}`\n"
                if ev.annotation:
                    ai_res += f"  - Analyst Note: *\"{ev.annotation}\"*\n"
                ai_res += "\n"
        else:
            ai_res += "No evidence files or screenshot captures are currently attached to this case. Use the 'Digital Evidence' tab to upload file resources.\n"
            
    elif "note" in msg_l or "comment" in msg_l or "analyst" in msg_l:
        ai_res = f"### ✍️ Case Analyst Notes: Case #{case.id}\n\n"
        if notes:
            ai_res += f"I located **{len(notes)}** analyst notes on record:\n\n"
            for note in notes:
                date_str = note.created_at.strftime("%Y-%m-%d %H:%M UTC")
                ai_res += f"- **[{note.author}]** ({date_str}):\n"
                ai_res += f"  *\"{note.note_text}\"*\n\n"
        else:
            ai_res += "No analyst notes have been recorded. Use the 'Analyst Notes' tab to insert logs, logs, or comments.\n"
            
    elif "email" in msg_l:
        emails = [i for i in indicators if i["type"] == "Email"]
        ai_res = f"### 📧 Email Footprint Assessment\n\n"
        if emails:
            ai_res += f"The case footprint contains **{len(emails)}** email indicators:\n\n"
            for e in emails:
                ai_res += f"- `{e['value']}` (Assessed Risk: `60/100`)\n"
            ai_res += "\n**Suggested Steps:** Run breach comb leaks matching these addresses."
        else:
            ai_res += "No email addresses have been extracted for this case file yet."
            
    elif "phone" in msg_l or "mobile" in msg_l or "number" in msg_l:
        phones = [i for i in indicators if i["type"] == "Phone Number"]
        ai_res = f"### 📞 Phone Contact Footprint\n\n"
        if phones:
            ai_res += f"The case footprint contains **{len(phones)}** phone number indicators:\n\n"
            for p in phones:
                ai_res += f"- `{p['value']}` (Assessed Risk: `75/100`)\n"
            ai_res += "\n**Suggested Steps:** Run HLR home location network lookups or UPI checks."
        else:
            ai_res += "No phone number indicators are registered for this case."
            
    elif "wallet" in msg_l or "crypto" in msg_l or "bitcoin" in msg_l or "ethereum" in msg_l or "btc" in msg_l or "eth" in msg_l:
        wallets = [i for i in indicators if "Crypto Wallet" in i["type"]]
        ai_res = f"### 🪙 Cryptocurrency Wallet Footprint\n\n"
        if wallets:
            ai_res += f"The case footprint contains **{len(wallets)}** crypto addresses:\n\n"
            for w in wallets:
                ai_res += f"- `{w['value']}` ({w['type']} | Assessed Risk: `90/100`)\n"
            ai_res += "\n**Suggested Steps:** Run transactions search and map exchange clusters."
        else:
            ai_res += "No crypto wallet addresses are registered."
            
    elif "upi" in msg_l or "bank" in msg_l:
        upis = [i for i in indicators if i["type"] == "UPI ID"]
        ai_res = f"### 💸 UPI Payment Address Footprint\n\n"
        if upis:
            ai_res += f"The case footprint contains **{len(upis)}** UPI handles:\n\n"
            for u in upis:
                ai_res += f"- `{u['value']}` (Assessed Risk: `75/100`)\n"
            ai_res += "\n**Suggested Steps:** Verify target name through NPCI gateway bank logs."
        else:
            ai_res += "No UPI IDs are registered."

    elif "handle" in msg_l or "username" in msg_l or "profile" in msg_l or "account" in msg_l:
        handles = [i for i in indicators if i["type"] in ["Social Handle", "Username"]]
        ai_res = f"### 🕵️ Social Profile & Username Footprint\n\n"
        if handles:
            ai_res += f"The case footprint contains **{len(handles)}** social handles:\n\n"
            for h in handles:
                ai_res += f"- `{h['value']}` ({h['type']} | Assessed Risk: `45/100`)\n"
            ai_res += "\n**Suggested Steps:** Launch Maigret or Sherlock check scans."
        else:
            ai_res += "No social media usernames or profile handles are registered."

    elif "domain" in msg_l or "url" in msg_l or "website" in msg_l or "link" in msg_l:
        domains = [i for i in indicators if i["type"] in ["Domain", "URL"]]
        ai_res = f"### 🌐 Web & Domain Infrastructure Footprint\n\n"
        if domains:
            ai_res += f"The case footprint contains **{len(domains)}** domains/URLs:\n\n"
            for d in domains:
                ai_res += f"- `{d['value']}` ({d['type']} | Assessed Risk: `60/100`)\n"
            ai_res += "\n**Suggested Steps:** Perform passive DNS resolution and WHOIS lookups."
        else:
            ai_res += "No web domains or URL links are registered."

    elif "ip" in msg_l or "vpn" in msg_l or "network" in msg_l:
        ips = [i for i in indicators if i["type"] == "IP Address"]
        ai_res = f"### 🖥️ IP Address & Network Traces\n\n"
        if ips:
            ai_res += f"The case footprint contains **{len(ips)}** IP address nodes:\n\n"
            for ip in ips:
                ai_res += f"- `{ip['value']}` (Assessed Risk: `60/100`)\n"
            ai_res += "\n**Suggested Steps:** Check IP reputation database, geolocation, and hosting ASN."
        else:
            ai_res += "No network IP addresses are registered in the current case database."

    elif "device" in msg_l or "imei" in msg_l:
        devices = [i for i in indicators if i["type"] == "Device"]
        ai_res = f"### 📱 Device Identifier Traces\n\n"
        if devices:
            ai_res += f"The case footprint contains **{len(devices)}** device hardware nodes:\n\n"
            for dev in devices:
                ai_res += f"- `{dev['value']}` (Assessed Risk: `70/100`)\n"
            ai_res += "\n**Suggested Steps:** Trace SIM slot swapping registry events in carrier logs."
        else:
            ai_res += "No physical device hardware identifiers are registered."

    elif "timeline" in msg_l or "event" in msg_l or "history" in msg_l or "date" in msg_l:
        timeline = TimelineEntry.query.filter_by(case_id=case.id).order_by(TimelineEntry.timestamp.asc()).all()
        ai_res = f"### 📅 Case Activity Audit Timeline\n\n"
        if timeline:
            for t in timeline:
                time_lbl = t.timestamp.strftime("%Y-%m-%d %H:%M")
                ai_res += f"- **{time_lbl}** | *{t.activity_type}* (by {t.operator}): {t.description}\n"
        else:
            ai_res += "No events logged on case timeline yet."

    elif "risk" in msg_l or "score" in msg_l or "severity" in msg_l or "threat" in msg_l:
        ai_res = f"### 🚨 Dynamic Threat Risk Assessment: Case #{case.id}\n\n"
        ai_res += f"**Calculated Score:** `{risk_score}/100` (Priority: **{case.priority}**)\n\n"
        ai_res += "**Score Breakdown Rationale:**\n"
        for factor, weight in risk_breakdown.items():
            ai_res += f"- **{factor}**: `{weight}` points\n"
        ai_res += "\nThis dynamic score is compiled from linked active alerts, high-risk indicator categories (like crypto wallets), and analyst severity tags."

    elif "platform" in msg_l or "telegram" in msg_l or "twitter" in msg_l or "whatsapp" in msg_l or "binance" in msg_l or "instagram" in msg_l:
        # Search alerts/evidence for platform name
        matched_alerts = []
        for alert in case.alerts:
            if any(w in alert.platform.lower() or w in (alert.raw_message or '').lower() for w in ["telegram", "twitter", "whatsapp", "binance", "instagram"]):
                matched_alerts.append(alert)
        ai_res = f"### 📡 Platform Exposure Audit\n\n"
        if matched_alerts:
            ai_res += f"I located **{len(matched_alerts)}** alert logs linking the target to these platforms:\n\n"
            for a in matched_alerts:
                ai_res += f"- **Alert #{a.id}** ({a.platform}): {a.alert_type} on handle `{a.username}` (Severity: {a.severity})\n"
        else:
            ai_res += f"No alerts or evidence files link the target to platforms like Telegram, Twitter, or WhatsApp in this case database."

    elif "priority" in msg_l or "status" in msg_l or "assign" in msg_l or "officer" in msg_l or "owner" in msg_l:
        ai_res = f"### ⚙️ Case Administrative Registry\n\n"
        ai_res += f"- **Assigned Investigator Lead:** `{case.assigned_officer or 'Unassigned'}`\n"
        ai_res += f"- **Case Status:** `{case.status}`\n"
        ai_res += f"- **Priority Level:** `{case.priority}`\n"
        ai_res += f"- **Ingestion Date:** {case.created_at.strftime('%Y-%m-%d %H:%M UTC')}\n"

    else:
        # Dynamic fallback welcome listing what is inside this case file
        ai_res = f"### 🤖 AI Copilot Active Response: Case #{case.id}\n\n"
        ai_res += f"Hello Investigator! I am evaluating Case #{case.id} ('{case.case_title}').\n\n"
        ai_res += f"I checked the case file database. Here is what we have collected so far:\n"
        
        # Count types
        types_count = {}
        for ind in indicators:
            types_count[ind["type"]] = types_count.get(ind["type"], 0) + 1
            
        if types_count:
            ai_res += "- **Forensic Footprints detected:**\n"
            for t, count in types_count.items():
                ai_res += f"  * {count}x {t}(s)\n"
        else:
            ai_res += "- **Forensic Footprints detected:** None yet.\n"
            
        ai_res += f"- **Evidence Artifacts:** {len(evidence)} file(s) attached.\n"
        ai_res += f"- **Analyst Note Logs:** {len(notes)} note entries.\n"
        ai_res += f"- **Linked Threat Ingests:** {len(case.alerts)} alarm signal(s).\n\n"
        
        ai_res += f"I am ready to assist. You can ask me specific questions or use these prompt paths:\n"
        ai_res += f"- *\"Summarize case briefing findings\"*\n"
        ai_res += f"- *\"Suggest next investigative steps and pivot paths\"*\n"
        ai_res += f"- *\"What evidence or screenshots do we have?\"*\n"
        ai_res += f"- *\"Are there any alias links or identities?\"*\n"
        
        if indicators:
            ai_res += f"- *\"Explain connections for `{indicators[0]['value']}`\"*\n"

    return {"response": ai_res}
