from flask import Blueprint, render_template, request, redirect, url_for, flash
from flask_login import login_required, current_user
from datetime import datetime
from models import db, Investigation, User, Alert, Case, TimelineEntry, Notification

investigation_bp = Blueprint("investigation", __name__)

def generate_mock_findings(target, target_type):
    """
    Generates realistic looking OSINT findings for demonstration purposes.
    """
    t_clean = target.strip()
    if target_type == "Username":
        return (
            f"[SHERLOCK PROFILE SEARCH ENGINE OUTPUT]\n"
            f"Scanning matches for suspect profile handle: '{t_clean}'\n"
            f"--------------------------------------------------\n"
            f"[+] GitHub Account: https://github.com/{t_clean} (Active)\n"
            f"[+] Telegram Handle: https://t.me/{t_clean} (Active)\n"
            f"[+] Reddit Profile: https://reddit.com/user/{t_clean} (Active)\n"
            f"[+] Steam Profile: https://steamcommunity.com/id/{t_clean} (Active)\n"
            f"[-] Twitter/X: Profile Not Found (404)\n"
            f"--------------------------------------------------\n"
            f"Scan finished. Identifiers found: 4/150 nodes."
        )
    elif target_type == "Email":
        return (
            f"[h8mail COMPROMISED CREDENTIAL DATABASE REPORT]\n"
            f"Searching leakcombo breaches records for email: '{t_clean}'\n"
            f"--------------------------------------------------\n"
            f"Breaches Found: 2 data dumps matched.\n\n"
            f"1. Leak: '2022_CryptoExchange_Hack'\n"
            f"   - Compromised Details: Username, Email, Phone Number, Password hash\n"
            f"   - Hash algorithm: bcrypt SHA256\n\n"
            f"2. Leak: 'Canva_Plaintext_Combo_2019'\n"
            f"   - Compromised Details: Email / Password mapping\n"
            f"   - plain text key match: 'P@ssword123'\n"
            f"--------------------------------------------------\n"
            f"Scan finished. Risk assessment: HIGH COMBINATOR RISK."
        )
    elif target_type == "Domain":
        return (
            f"[SHODAN PORT TELEMETRY & SUBLIST3R DNS SCAN]\n"
            f"Mapping host subdomain sockets for: '{t_clean}'\n"
            f"--------------------------------------------------\n"
            f"DNS Subdomains Found:\n"
            f"  - api.{t_clean}\n"
            f"  - dev.{t_clean}\n"
            f"  - admin.{t_clean}\n\n"
            f"Open Server Ports banners:\n"
            f"  - Port 80 (HTTP): nginx v1.18.0 (Active)\n"
            f"  - Port 443 (HTTPS): TLS cert issued by Let's Encrypt (Active)\n"
            f"  - Port 22 (SSH): OpenSSH 8.2p1 (Status: Open)\n"
            f"  - Port 3306 (MySQL): Database listener (Access blocked by firewall)\n"
            f"--------------------------------------------------\n"
            f"Scan finished. Infrastructure footprints parsed."
        )
    else:
        return (
            f"[SOCIAL MEDIA OSINT PROFILE SCAN]\n"
            f"Resolving digital fingerprints across forums for: '{t_clean}'\n"
            f"--------------------------------------------------\n"
            f"[+] Target Activity Match: Suspicious threads on Telegram channels\n"
            f"[+] Target Associated IP Log: 198.51.100.42\n"
            f"[+] Target Threat Type: Impersonation / Financial Fraud vector\n"
            f"--------------------------------------------------\n"
            f"Scan finished. Threat evaluation: CRITICAL RISK."
        )

@investigation_bp.route("/investigation")
@login_required
def investigation():
    # Enforce Officer access: standard officers only see investigations assigned to them
    if current_user.role == "admin":
        history = Investigation.query.order_by(Investigation.created_at.desc()).all()
    else:
        history = Investigation.query.filter_by(assigned_officer=current_user.username).order_by(Investigation.created_at.desc()).all()

    # Split into Active queue vs completed/pending history
    queue = [i for i in history if i.status in ["Pending", "Active"]]
    completed = [i for i in history if i.status == "Completed"]
    
    officers = User.query.filter_by(role="officer").all()
    alerts = Alert.query.all()
    cases = Case.query.all()

    return render_template(
        "investigation.html",
        queue=queue,
        history=completed,
        officers=officers,
        alerts=alerts,
        cases=cases,
        current_user=current_user
    )

@investigation_bp.route("/investigation/create", methods=["POST"])
@login_required
def create_investigation():
    target = request.form.get("target")
    target_type = request.form.get("target_type", "Username")
    priority = request.form.get("priority", "Medium")
    assigned_officer = request.form.get("assigned_officer", current_user.username)
    if current_user.role != "admin":
        assigned_officer = current_user.username
    alert_id = request.form.get("alert_id")
    case_id = request.form.get("case_id")

    # Link inputs validation
    alert_val = int(alert_id) if alert_id else None
    case_val = int(case_id) if case_id else None

    if not case_val:
        flash("An active Case must be selected to link this investigation.", "danger")
        return redirect(url_for("investigation.investigation"))

    # Duplicate Target checking
    target_clean = target.strip()
    existing_inv = Investigation.query.filter_by(case_id=case_val, target_type=target_type).filter(Investigation.target.ilike(target_clean)).first()
    if existing_inv:
        flash(f"Duplicate Target Check: An investigation for target '{target_clean}' ({target_type}) is already active or recorded under this Case (Investigation #{existing_inv.id}).", "warning")
        return redirect(url_for("investigation.investigation"))

    # Check permission if linking alert or case
    if current_user.role != "admin":
        if alert_val:
            alert_obj = db.session.get(Alert, alert_val)
            if not alert_obj or alert_obj.assigned_to != current_user.username:
                flash("Access Denied: You cannot link this alert.", "danger")
                return redirect(url_for("investigation.investigation"))
        if case_val:
            case_obj = db.session.get(Case, case_val)
            if not case_obj or case_obj.assigned_officer != current_user.username:
                flash("Access Denied: You cannot link this case.", "danger")
                return redirect(url_for("investigation.investigation"))

    new_inv = Investigation(
        target=target,
        target_type=target_type,
        status="Pending",
        priority=priority,
        assigned_officer=assigned_officer,
        alert_id=alert_val,
        case_id=case_val
    )
    db.session.add(new_inv)
    db.session.flush()

    # Timeline entry for Investigation
    t_inv = TimelineEntry(
        object_type="investigation",
        object_id=new_inv.id,
        activity_type="Investigation Started",
        description=f"Investigation INV-#{new_inv.id} created for target: '{target}'. Status: Pending.",
        operator=current_user.username
    )
    db.session.add(t_inv)

    # Link timelines to Alert/Case if applicable
    if alert_val:
        t_alert = TimelineEntry(
            object_type="alert",
            object_id=alert_val,
            activity_type="Investigation Started",
            description=f"OSINT Investigation INV-#{new_inv.id} triggered to scan target '{target}'.",
            operator=current_user.username
        )
        db.session.add(t_alert)
    if case_val:
        t_case = TimelineEntry(
            object_type="case",
            object_id=case_val,
            activity_type="Investigation Started",
            description=f"OSINT Investigation INV-#{new_inv.id} launched for case mapping.",
            operator=current_user.username
        )
        db.session.add(t_case)

    db.session.commit()
    
    # Notify officer of investigation assignment
    if assigned_officer:
        db.session.add(Notification(
            username=assigned_officer,
            message=f"New OSINT Investigation INV-#{new_inv.id} ({new_inv.target}) has been assigned to you.",
            notification_type="investigation_assigned"
        ))
        db.session.commit()

    flash(f"OSINT Investigation INV-#{new_inv.id} queued successfully.", "success")
    return redirect(url_for("investigation.investigation"))

@investigation_bp.route("/investigation/<int:inv_id>")
@login_required
def view_investigation_details(inv_id):
    inv = db.get_or_404(Investigation, inv_id)
    if current_user.role != "admin" and inv.assigned_officer != current_user.username:
        return "Access Denied", 403

    officers = User.query.filter_by(role="officer").all()
    timeline = TimelineEntry.query.filter_by(object_type="investigation", object_id=inv_id).order_by(TimelineEntry.timestamp.desc()).all()
    
    # Load associated alert and case
    alert = db.session.get(Alert, inv.alert_id) if inv.alert_id else None
    case = db.session.get(Case, inv.case_id) if inv.case_id else None

    return render_template(
        "investigation_details.html",
        investigation=inv,
        timeline=timeline,
        alert=alert,
        case=case,
        officers=officers,
        current_user=current_user
    )

@investigation_bp.route("/investigation/<int:inv_id>/update-status", methods=["POST"])
@login_required
def update_status(inv_id):
    inv = db.get_or_404(Investigation, inv_id)
    if current_user.role != "admin" and inv.assigned_officer != current_user.username:
        return "Access Denied", 403

    status = request.form.get("status")
    priority = request.form.get("priority")
    assigned_officer = request.form.get("assigned_officer")

    changes = []
    if status and status != inv.status:
        changes.append(f"status updated to '{status}'")
        inv.status = status
        
        # If status moves to Completed, automatically populate mock findings
        if status == "Completed":
            inv.results_json = generate_mock_findings(inv.target, inv.target_type)
            
            # Log completed timeline
            t_comp = TimelineEntry(
                object_type="investigation",
                object_id=inv.id,
                activity_type="Investigation Completed",
                description=f"OSINT Scan completed. Target findings compiled.",
                operator=current_user.username
            )
            db.session.add(t_comp)
            
    if current_user.role == "admin":
        if priority and priority != inv.priority:
            changes.append(f"priority updated to '{priority}'")
            inv.priority = priority
        if assigned_officer and assigned_officer != inv.assigned_officer:
            changes.append(f"assigned officer shifted to '{assigned_officer}'")
            inv.assigned_officer = assigned_officer
            db.session.add(Notification(
                username=assigned_officer,
                message=f"OSINT Investigation INV-#{inv.id} ({inv.target}) has been assigned to you by Admin {current_user.username}.",
                notification_type="investigation_assigned"
            ))

    if changes:
        db.session.flush()
        
        # General timeline update
        t_inv = TimelineEntry(
            object_type="investigation",
            object_id=inv.id,
            activity_type="Investigation Updated",
            description="Parameters changed: " + ", ".join(changes),
            operator=current_user.username
        )
        db.session.add(t_inv)
        db.session.commit()
        flash("Investigation updated.", "success")
    else:
        flash("No changes detected.", "info")

    return redirect(url_for("investigation.view_investigation_details", inv_id=inv_id))

@investigation_bp.route("/investigation/<int:inv_id>/add-note", methods=["POST"])
@login_required
def add_note(inv_id):
    inv = db.get_or_404(Investigation, inv_id)
    if current_user.role != "admin" and inv.assigned_officer != current_user.username:
        return "Access Denied", 403

    note_text = request.form.get("note_text")
    if note_text:
        # Save note inside the Timeline Entry as an activity type "Note Added"
        timeline = TimelineEntry(
            object_type="investigation",
            object_id=inv.id,
            activity_type="Note Added",
            description=note_text,
            operator=current_user.username
        )
        db.session.add(timeline)
        db.session.commit()
        flash("Discovery log note added.", "success")
    return redirect(url_for("investigation.view_investigation_details", inv_id=inv_id))

@investigation_bp.route("/investigation/<int:inv_id>/assign", methods=["POST"])
@login_required
def assign_investigation(inv_id):
    if current_user.role != "admin":
        return "Access Denied", 403

    inv = db.get_or_404(Investigation, inv_id)
    officer_username = request.form.get("assigned_officer")
    
    old_officer = inv.assigned_officer
    inv.assigned_officer = officer_username
    if inv.status == "Pending":
        inv.status = "Active"

    db.session.flush()

    desc = f"Investigation assigned to 🕵️ {officer_username}." if not old_officer else f"Reassigned from 🕵️ {old_officer} to 🕵️ {officer_username}."
    t_inv = TimelineEntry(
        object_type="investigation",
        object_id=inv.id,
        activity_type="Investigation Assigned",
        description=desc,
        operator=current_user.username
    )
    db.session.add(t_inv)
    
    # Notify officer of assignment
    if officer_username:
        db.session.add(Notification(
            username=officer_username,
            message=f"OSINT Investigation INV-#{inv.id} ({inv.target}) has been assigned to you by Admin {current_user.username}.",
            notification_type="investigation_assigned"
        ))

    db.session.commit()

    flash(f"Investigation assigned to {officer_username}.", "success")
    return redirect(url_for("investigation.view_investigation_details", inv_id=inv_id))
