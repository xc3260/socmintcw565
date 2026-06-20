import io
import json
from datetime import datetime
from fpdf import FPDF
from docx import Document
from flask import render_template

class ReportExporter:
    @staticmethod
    def compile_report_data(case, indicators, risk_score, risk_breakdown, notes, evidence, timeline_events):
        """
        Compiles the report data structure to be exported.
        """
        now = datetime.now()
        data = {
            "title": f"SOCMINT Case Threat Intelligence Report - {case.case_title}",
            "case_id": case.id,
            "classification": "RESTRICTED // LAW ENFORCEMENT SENSITIVE",
            "date": now.strftime("%Y-%m-%d %H:%M:%S"),
            "analyst": case.assigned_officer or "Unassigned",
            "metadata": {
                "case_title": case.case_title,
                "priority": case.priority,
                "status": case.status,
                "created_at": case.created_at.strftime("%Y-%m-%d %H:%M:%S") if case.created_at else "N/A",
                "closed_at": case.closed_at.strftime("%Y-%m-%d %H:%M:%S") if case.closed_at else "N/A"
            },
            "executive_summary": case.description or "No executive briefing provided.",
            "risk_assessment": {
                "score": risk_score,
                "breakdown": risk_breakdown
            },
            "targets": [
                {"value": ind.value, "type": ind.type, "severity": ind.severity, "confidence": ind.confidence}
                for ind in indicators
            ],
            "evidence": [
                {
                    "title": ev.title,
                    "type": ev.evidence_type,
                    "added_by": ev.added_by,
                    "tags": ev.tags,
                    "associated_entity": ev.associated_entity,
                    "annotation": ev.annotation,
                    "created_at": ev.created_at.strftime("%Y-%m-%d %H:%M:%S") if ev.created_at else "N/A"
                }
                for ev in evidence
            ],
            "timeline": [
                {
                    "title": event["title"],
                    "description": event["description"],
                    "operator": event["operator"],
                    "timestamp": event["timestamp"].strftime("%Y-%m-%d %H:%M") if isinstance(event["timestamp"], datetime) else str(event["timestamp"])
                }
                for event in timeline_events
            ],
            "notes": [
                {
                    "author": n.author,
                    "text": n.note_text,
                    "created_at": n.created_at.strftime("%Y-%m-%d %H:%M:%S") if n.created_at else "N/A"
                }
                for n in notes
            ],
            "recommendations": "1. Deploy sensor alerts on identified username handles.\n2. Execute periodic domain WHOIS audits on active nodes.\n3. Trace cryptocurrency fund hops to exchange channels."
        }
        return data

    @classmethod
    def export_json(cls, data):
        return json.dumps(data, indent=4).encode('utf-8')

    @classmethod
    def export_markdown(cls, data):
        md = f"""# {data['title']}
**Case ID:** #{data['case_id']}  
**Classification:** {data['classification']}  
**Date Generated:** {data['date']}  
**Assigned Analyst:** {data['analyst']}  

---

## 1. Executive Summary
{data['executive_summary']}

---

## 2. Risk Assessment
* **Threat Score Rating:** {data['risk_assessment']['score']}/100
* **Breakdown Factors:**
"""
        if isinstance(data['risk_assessment']['breakdown'], dict):
            for factor, weight in data['risk_assessment']['breakdown'].items():
                md += f"  - {factor}: {weight} point(s)\n"
        else:
            for signal in data['risk_assessment']['breakdown']:
                md += f"  - {signal}\n"

        md += "\n## 3. Target Indicators\n"
        if data['targets']:
            md += "| Indicator | Type | Severity | Confidence |\n|---|---|---|---|\n"
            for t in data['targets']:
                md += f"| `{t['value']}` | {t['type']} | {t['severity']} | {t['confidence']}% |\n"
        else:
            md += "*No threat indicators registered.*\n"

        md += "\n## 4. Digital Evidence Log\n"
        if data['evidence']:
            for ev in data['evidence']:
                md += f"### {ev['title']} ({ev['type']})\n"
                md += f"- **Added By:** {ev['added_by']} on {ev['created_at']}\n"
                if ev['associated_entity']:
                    md += f"- **Associated Entity:** `{ev['associated_entity']}`\n"
                if ev['tags']:
                    md += f"- **Tags:** `{ev['tags']}`\n"
                if ev['annotation']:
                    md += f"- **Analyst Note:** *\"{ev['annotation']}\"*\n"
                md += "\n"
        else:
            md += "*No evidence logs recorded.*\n"

        md += "\n## 5. Chronological Investigation Timeline\n"
        for t in data['timeline']:
            md += f"- **{t['timestamp']}** | *{t['title']}* (by {t['operator']}): {t['description']}\n"

        md += f"\n## 6. Recommendations & Action Plan\n{data['recommendations']}\n"
        return md.encode('utf-8')

    @classmethod
    def export_docx(cls, data):
        doc = Document()
        
        # Cover/Header info
        doc.add_heading(data['title'], level=1)
        p = doc.add_paragraph()
        p.add_run(f"Case ID: #{data['case_id']}\n").bold = True
        p.add_run(f"Classification: {data['classification']}\n")
        p.add_run(f"Date: {data['date']}\n")
        p.add_run(f"Analyst: {data['analyst']}\n")
        
        doc.add_heading("1. Executive Summary", level=2)
        doc.add_paragraph(data['executive_summary'])

        doc.add_heading("2. Risk Assessment", level=2)
        doc.add_paragraph(f"Threat Score: {data['risk_assessment']['score']}/100")
        doc.add_paragraph("Risk Factors:")
        if isinstance(data['risk_assessment']['breakdown'], dict):
            for factor, weight in data['risk_assessment']['breakdown'].items():
                doc.add_paragraph(f"  - {factor}: {weight} point(s)", style='List Bullet')
        else:
            for signal in data['risk_assessment']['breakdown']:
                doc.add_paragraph(signal, style='List Bullet')

        doc.add_heading("3. Target Indicators", level=2)
        table = doc.add_table(rows=1, cols=4)
        hdr_cells = table.rows[0].cells
        hdr_cells[0].text = 'Indicator'
        hdr_cells[1].text = 'Type'
        hdr_cells[2].text = 'Severity'
        hdr_cells[3].text = 'Confidence'
        for t in data['targets']:
            row_cells = table.add_row().cells
            row_cells[0].text = t['value']
            row_cells[1].text = t['type']
            row_cells[2].text = t['severity']
            row_cells[3].text = f"{t['confidence']}%"

        doc.add_heading("4. Digital Evidence Log", level=2)
        for ev in data['evidence']:
            doc.add_heading(f"{ev['title']} ({ev['type']})", level=3)
            doc.add_paragraph(f"Added on {ev['created_at']} by {ev['added_by']}")
            if ev['associated_entity']:
                doc.add_paragraph(f"Associated Indicator: {ev['associated_entity']}")
            if ev['annotation']:
                doc.add_paragraph(f"Analyst Annotation: {ev['annotation']}")

        doc.add_heading("5. Chronological Investigation Timeline", level=2)
        for t in data['timeline']:
            doc.add_paragraph(
                f"{t['timestamp']} | {t['title']} (by {t['operator']}): {t['description']}",
                style='List Bullet'
            )

        doc.add_heading("6. Recommendations", level=2)
        doc.add_paragraph(data['recommendations'])

        f_stream = io.BytesIO()
        doc.save(f_stream)
        f_stream.seek(0)
        return f_stream.read()

    @classmethod
    def export_pdf(cls, data):
        pdf = FPDF()
        pdf.add_page()
        pdf.set_font("Helvetica", "B", 16)
        
        # Cover Page / Header
        pdf.cell(0, 10, data['title'], ln=True, align='C')
        pdf.ln(5)
        pdf.set_font("Helvetica", "", 10)
        pdf.cell(0, 6, f"Case ID: #{data['case_id']}", ln=True)
        pdf.cell(0, 6, f"Classification: {data['classification']}", ln=True)
        pdf.cell(0, 6, f"Generated: {data['date']}", ln=True)
        pdf.cell(0, 6, f"Analyst: {data['analyst']}", ln=True)
        pdf.ln(10)

        # Executive Summary
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "1. Executive Summary", ln=True)
        pdf.set_font("Helvetica", "", 10)
        # Using multi_cell to handle wrapping
        pdf.multi_cell(0, 5, data['executive_summary'])
        pdf.ln(5)

        # Risk Score
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "2. Risk Assessment", ln=True)
        pdf.set_font("Helvetica", "", 10)
        pdf.cell(0, 6, f"Threat Score Rating: {data['risk_assessment']['score']}/100", ln=True)
        if isinstance(data['risk_assessment']['breakdown'], dict):
            for factor, weight in data['risk_assessment']['breakdown'].items():
                pdf.cell(0, 5, f" - {factor}: {weight} point(s)", ln=True)
        else:
            for signal in data['risk_assessment']['breakdown']:
                pdf.cell(0, 5, f" - {signal}", ln=True)
        pdf.ln(5)

        # Target list
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "3. Target Threat Indicators", ln=True)
        pdf.set_font("Helvetica", "B", 10)
        # Table Header
        pdf.cell(70, 6, "Indicator Value", border=1)
        pdf.cell(40, 6, "Type", border=1)
        pdf.cell(40, 6, "Severity", border=1)
        pdf.cell(30, 6, "Confidence", border=1, ln=True)
        pdf.set_font("Helvetica", "", 10)
        for t in data['targets']:
            pdf.cell(70, 6, t['value'][:33], border=1)
            pdf.cell(40, 6, t['type'], border=1)
            pdf.cell(40, 6, t['severity'], border=1)
            pdf.cell(30, 6, f"{t['confidence']}%", border=1, ln=True)
        pdf.ln(5)

        # Timeline
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "4. Chronological Investigation Timeline", ln=True)
        pdf.set_font("Helvetica", "", 9)
        for t in data['timeline']:
            lbl = f"[{t['timestamp']}] {t['title']} (by {t['operator']}): {t['description']}"
            pdf.multi_cell(0, 4, lbl)
            pdf.ln(1)
        pdf.ln(5)

        # Recommendations
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "5. Analyst Action Recommendations", ln=True)
        pdf.set_font("Helvetica", "", 10)
        pdf.multi_cell(0, 5, data['recommendations'])

        f_stream = io.BytesIO()
        pdf.output(f_stream)
        f_stream.seek(0)
        return f_stream.read()
