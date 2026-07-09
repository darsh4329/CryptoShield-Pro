import time
from pathlib import Path
from typing import Dict, Any, List
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from cryptoshield.logger import log_event

class PDFReportGenerator:
    @staticmethod
    def generate_report(
        output_path: str,
        stats: Dict[str, int],
        recent_activities: List[str],
        vault_summary: Dict[str, Any],
        integrity_status: List[Dict[str, Any]]
    ) -> None:
        """
        Generates a professional cybersecurity audit PDF report for CryptoShield Pro.
        """
        # Ensure parent directories exist
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        
        doc = SimpleDocTemplate(
            output_path,
            pagesize=letter,
            rightMargin=54,
            leftMargin=54,
            topMargin=54,
            bottomMargin=54
        )
        
        styles = getSampleStyleSheet()
        
        # Define Custom Color Palette (Cybersecurity Dark/Teal Theme)
        PRIMARY_COLOR = colors.HexColor("#0D1B2A")   # Dark Navy
        ACCENT_COLOR = colors.HexColor("#00B4D8")    # Cyber Blue
        BG_LIGHT = colors.HexColor("#F8F9FA")        # Soft White
        TEXT_DARK = colors.HexColor("#1B263B")       # Navy Gray
        BORDER_COLOR = colors.HexColor("#E2E8F0")    # Border Gray
        
        # Custom Typography Styles
        title_style = ParagraphStyle(
            "DocTitle",
            parent=styles["Title"],
            fontName="Helvetica-Bold",
            fontSize=24,
            leading=28,
            textColor=PRIMARY_COLOR,
            alignment=0, # Left-aligned
            spaceAfter=15
        )
        
        subtitle_style = ParagraphStyle(
            "DocSubTitle",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=11,
            leading=14,
            textColor=colors.HexColor("#64748B"),
            spaceAfter=25
        )
        
        h1_style = ParagraphStyle(
            "DocH1",
            parent=styles["Heading1"],
            fontName="Helvetica-Bold",
            fontSize=16,
            leading=20,
            textColor=PRIMARY_COLOR,
            spaceBefore=15,
            spaceAfter=10,
            keepWithNext=True
        )
        
        body_style = ParagraphStyle(
            "DocBody",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=10,
            leading=14,
            textColor=TEXT_DARK,
            spaceAfter=8
        )
        
        th_style = ParagraphStyle(
            "TableHeader",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=10,
            leading=12,
            textColor=colors.white
        )
        
        td_style = ParagraphStyle(
            "TableCell",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=9,
            leading=11,
            textColor=TEXT_DARK
        )

        story = []
        
        # --- TITLE BLOCK ---
        story.append(Paragraph("CryptoShield Pro", title_style))
        story.append(Paragraph("Cryptographic Operations & Cybersecurity Audit Report", subtitle_style))
        
        # Decorative divider line
        divider = Table([[""]], colWidths=[500])
        divider.setStyle(TableStyle([
            ("LINEABOVE", (0, 0), (-1, -1), 2, ACCENT_COLOR),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 0),
        ]))
        story.append(divider)
        story.append(Spacer(1, 15))
        
        # --- METADATA TABLE ---
        meta_data = [
            [Paragraph("<b>Report Generated:</b>", td_style), Paragraph(time.strftime("%Y-%m-%d %H:%M:%S"), td_style)],
            [Paragraph("<b>Security Level:</b>", td_style), Paragraph("<font color='#E63946'><b>INTERNAL ONLY</b></font>", td_style)],
            [Paragraph("<b>Suite Version:</b>", td_style), Paragraph("v1.0.0 (Production)", td_style)]
        ]
        meta_table = Table(meta_data, colWidths=[130, 370])
        meta_table.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(meta_table)
        story.append(Spacer(1, 20))
        
        # --- SECTION 1: SYSTEM STATISTICS ---
        story.append(Paragraph("1. Cryptographic Operation Counters", h1_style))
        story.append(Paragraph("The counters below represent the total volume of security-related actions executed since installation.", body_style))
        story.append(Spacer(1, 8))
        
        stats_data = [
            [Paragraph("<b>Metric</b>", th_style), Paragraph("<b>Count</b>", th_style)]
        ]
        for key, display_name in [
            ("encrypted_files", "Files Encrypted"),
            ("decrypted_files", "Files Decrypted"),
            ("key_pairs_generated", "Asymmetric Key Pairs Generated"),
            ("hashes_created", "Cryptographic Hashes Generated"),
            ("integrity_checks", "Integrity Scans Completed")
        ]:
            val = stats.get(key, 0)
            stats_data.append([Paragraph(display_name, td_style), Paragraph(str(val), td_style)])
            
        stats_table = Table(stats_data, colWidths=[350, 150])
        stats_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), PRIMARY_COLOR),
            ("GRID", (0, 0), (-1, -1), 0.5, BORDER_COLOR),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, BG_LIGHT]),
            ("PADDING", (0, 0), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.append(stats_table)
        story.append(Spacer(1, 20))
        
        # --- SECTION 2: SECURE VAULT METRICS ---
        story.append(Paragraph("2. Secure Vault Snapshot", h1_style))
        story.append(Paragraph(
            f"The Secure Vault contains encrypted credentials and sensitive notes. "
            f"All values are cryptographically shielded in local storage.", body_style
        ))
        
        vault_data = [
            [Paragraph("<b>Vault Status:</b>", td_style), Paragraph("<b>Unlocked/Configured</b>" if vault_summary.get("initialized") else "<b>Not Initialized</b>", td_style)],
            [Paragraph("<b>Stored Credentials:</b>", td_style), Paragraph(f"{vault_summary.get('credentials_count', 0)} accounts", td_style)],
            [Paragraph("<b>Stored Secure Notes:</b>", td_style), Paragraph(f"{vault_summary.get('notes_count', 0)} notes", td_style)],
            [Paragraph("<b>Encryption Protocol:</b>", td_style), Paragraph("AES-256-GCM (Zero-Knowledge)", td_style)]
        ]
        vault_table = Table(vault_data, colWidths=[150, 350])
        vault_table.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.5, BORDER_COLOR),
            ("BACKGROUND", (0, 0), (0, -1), BG_LIGHT),
            ("PADDING", (0, 0), (-1, -1), 6),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.append(vault_table)
        story.append(Spacer(1, 20))
        
        # --- SECTION 3: INTEGRITY CHECKS ---
        story.append(Paragraph("3. Integrity Monitor Logs", h1_style))
        if not integrity_status:
            story.append(Paragraph("No file integrity records or baseline checks found.", body_style))
        else:
            story.append(Paragraph("Below is a log of recent baseline matching audits:", body_style))
            story.append(Spacer(1, 8))
            
            integrity_headers = [
                [Paragraph("<b>Scan Target</b>", th_style), Paragraph("<b>Status</b>", th_style), Paragraph("<b>Timestamp</b>", th_style)]
            ]
            for item in integrity_status:
                tgt = item.get("target", "Unknown")
                status = "<font color='green'><b>PASS</b></font>" if item.get("passed") else "<font color='red'><b>TAMPERED</b></font>"
                ts = item.get("time", "")
                integrity_headers.append([Paragraph(tgt, td_style), Paragraph(status, td_style), Paragraph(ts, td_style)])
                
            integrity_table = Table(integrity_headers, colWidths=[230, 100, 170])
            integrity_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), PRIMARY_COLOR),
                ("GRID", (0, 0), (-1, -1), 0.5, BORDER_COLOR),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, BG_LIGHT]),
                ("PADDING", (0, 0), (-1, -1), 6),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]))
            story.append(integrity_table)
        story.append(Spacer(1, 20))
        
        # --- PAGE BREAK FOR LOGS ---
        story.append(PageBreak())
        
        # --- SECTION 4: AUDIT LOG LOGS ---
        story.append(Paragraph("4. Audit Trail Log Summary", h1_style))
        story.append(Paragraph("Recent activity logs recorded in the system audit file:", body_style))
        story.append(Spacer(1, 8))
        
        log_rows = [[Paragraph("<b>Activity Log Entry</b>", th_style)]]
        for log_entry in recent_activities:
            # Escape HTML characters so PDF compiler doesn't throw errors on raw brackets in logs
            escaped_entry = log_entry.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            log_rows.append([Paragraph(escaped_entry, td_style)])
            
        log_table = Table(log_rows, colWidths=[500])
        log_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), PRIMARY_COLOR),
            ("GRID", (0, 0), (-1, -1), 0.5, BORDER_COLOR),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, BG_LIGHT]),
            ("PADDING", (0, 0), (-1, -1), 5),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.append(log_table)
        
        # Build PDF
        try:
            doc.build(story)
            log_event(f"Generated PDF audit report successfully: '{output_path}'")
        except Exception as e:
            log_event(f"Failed to compile PDF report: {str(e)}", "error")
            raise IOError(f"PDF build failed: {str(e)}")
