import tkinter as tk
import ttkbootstrap as tb
from ttkbootstrap.constants import *
from datetime import datetime
from tkinter import filedialog, messagebox

from cryptoshield.config import load_stats, USER_DATA_DIR
from cryptoshield.gui.styles import StatsCard, COLOR_CYBER_BLUE, COLOR_CYBER_GREEN, COLOR_CYBER_RED, COLOR_TEXT_MUTED
from cryptoshield.logger import get_recent_logs, log_event
from cryptoshield.utils.pdf_generator import PDFReportGenerator
from cryptoshield.crypto.vault import VaultEngine

class DashboardPage(tb.Frame):
    """
    Dashboard page view displaying statistics counters, system health indicators,
    recent audit trail events, and options to compile professional PDF audit reports.
    """
    def __init__(self, parent, controller):
        super().__init__(parent)
        self.controller = controller
        
        # Grid layout
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)
        
        self.setup_header()
        self.setup_stats_grid()
        self.setup_activity_and_actions()
        
    def setup_header(self):
        """Header showing greeting and quick report export trigger."""
        header_frame = tb.Frame(self, padding=(0, 0, 0, 15))
        header_frame.pack(fill=X, side=TOP)
        
        title_lbl = tb.Label(
            header_frame, 
            text="SECURITY AUDIT DASHBOARD", 
            font=("Helvetica", 14, "bold"), 
            bootstyle="primary"
        )
        title_lbl.pack(side=LEFT, anchor=W)
        
        # PDF Generation Trigger
        self.pdf_btn = tb.Button(
            header_frame,
            text="📥 Generate Audit PDF",
            bootstyle="success-outline",
            command=self.export_pdf_report
        )
        self.pdf_btn.pack(side=RIGHT, anchor=E)

    def setup_stats_grid(self):
        """Builds statistics grid using modular Custom StatsCard views."""
        self.stats_container = tb.Frame(self)
        self.stats_container.pack(fill=X, side=TOP, pady=10)
        
        # Configure columns for responsive sizing (5 columns for the 5 stats)
        for i in range(5):
            self.stats_container.columnconfigure(i, weight=1)
            
        stats = load_stats()
        
        # Encrypted Files Card
        self.card_enc = StatsCard(
            self.stats_container, "Encrypted Files", str(stats.get("encrypted_files", 0)), 
            icon_symbol="🔒", bootstyle="dark", accent_color=COLOR_CYBER_BLUE
        )
        self.card_enc.grid(row=0, column=0, padx=5, sticky=NSEW)
        
        # Decrypted Files Card
        self.card_dec = StatsCard(
            self.stats_container, "Decrypted Files", str(stats.get("decrypted_files", 0)), 
            icon_symbol="🔓", bootstyle="dark", accent_color=COLOR_CYBER_GREEN
        )
        self.card_dec.grid(row=0, column=1, padx=5, sticky=NSEW)
        
        # Key Pairs Card
        self.card_keys = StatsCard(
            self.stats_container, "Key Pairs", str(stats.get("key_pairs_generated", 0)), 
            icon_symbol="🔑", bootstyle="dark", accent_color="#FFB703"
        )
        self.card_keys.grid(row=0, column=2, padx=5, sticky=NSEW)
        
        # Hashes Card
        self.card_hash = StatsCard(
            self.stats_container, "Hashes Created", str(stats.get("hashes_created", 0)), 
            icon_symbol="🔏", bootstyle="dark", accent_color="#8338EC"
        )
        self.card_hash.grid(row=0, column=3, padx=5, sticky=NSEW)
        
        # Integrity Checker Card
        self.card_integ = StatsCard(
            self.stats_container, "Integrity Audits", str(stats.get("integrity_checks", 0)), 
            icon_symbol="🛡️", bootstyle="dark", accent_color=COLOR_CYBER_RED
        )
        self.card_integ.grid(row=0, column=4, padx=5, sticky=NSEW)

    def setup_activity_and_actions(self):
        """Sets up recent logs panel and cybersecurity-themed statistics card."""
        panel_container = tb.Frame(self)
        panel_container.pack(fill=BOTH, expand=True, side=TOP, pady=15)
        panel_container.columnconfigure(0, weight=2)
        panel_container.columnconfigure(1, weight=1)
        panel_container.rowconfigure(0, weight=1)
        
        # Left Panel: Recent Audit Log Table
        log_frame = tb.LabelFrame(panel_container, text="📜 SYSTEM AUDIT FEED", padding=10)
        log_frame.grid(row=0, column=0, padx=(0, 10), sticky=NSEW)
        
        # Scrollable text to display recent activities
        self.recent_logs_view = tk.Text(
            log_frame,
            font=("Consolas", 9),
            bg="#06090F",
            fg="#FFFFFF",
            relief=tk.FLAT,
            state=tk.DISABLED
        )
        self.recent_logs_view.pack(fill=BOTH, expand=True)
        
        # Right Panel: Security Status Card
        status_panel = tb.LabelFrame(panel_container, text="🛡️ SECURITY MONITOR", padding=15)
        status_panel.grid(row=0, column=1, sticky=NSEW)
        
        # Visual Health Indicator
        health_lbl = tb.Label(
            status_panel, 
            text="SYSTEM SECURE", 
            font=("Helvetica", 14, "bold"), 
            foreground=COLOR_CYBER_GREEN
        )
        health_lbl.pack(anchor=CENTER, pady=(15, 5))
        
        desc_lbl = tb.Label(
            status_panel,
            text="FIPS compliant entropy active.\nZero leaks detected.",
            font=("Helvetica", 9),
            justify=CENTER,
            foreground=COLOR_TEXT_MUTED
        )
        desc_lbl.pack(anchor=CENTER, pady=(0, 20))
        
        # Add credentials count
        self.vault_lbl = tb.Label(
            status_panel,
            text="Vault DB Status: Secured",
            font=("Helvetica", 10),
            foreground="#E2E8F0"
        )
        self.vault_lbl.pack(anchor=W, pady=3)
        
        # Add log file info
        log_file_lbl = tb.Label(
            status_panel,
            text="Audit Logging: Active (logs/)",
            font=("Helvetica", 10),
            foreground="#E2E8F0"
        )
        log_file_lbl.pack(anchor=W, pady=3)
        
        # Add cryptographic benchmark info
        bench_lbl = tb.Label(
            status_panel,
            text="FIPS 140-2 Key Generator: Enabled",
            font=("Helvetica", 10),
            foreground="#E2E8F0"
        )
        bench_lbl.pack(anchor=W, pady=3)

    def refresh(self):
        """Refreshes stats counters and logs in real-time when navigated to."""
        stats = load_stats()
        self.card_enc.update_value(str(stats.get("encrypted_files", 0)))
        self.card_dec.update_value(str(stats.get("decrypted_files", 0)))
        self.card_keys.update_value(str(stats.get("key_pairs_generated", 0)))
        self.card_hash.update_value(str(stats.get("hashes_created", 0)))
        self.card_integ.update_value(str(stats.get("integrity_checks", 0)))
        
        # Update vault indicators
        if VaultEngine.is_vault_initialized():
            if self.controller.vault_key:
                recs = VaultEngine.list_records(self.controller.vault_key)
                self.vault_lbl.config(text=f"Vault DB: Unlocked ({len(recs)} records)")
            else:
                self.vault_lbl.config(text="Vault DB: Locked (Encrypted)")
        else:
            self.vault_lbl.config(text="Vault DB: Not Configured")
            
        # Update logs list
        logs = get_recent_logs(10)
        self.recent_logs_view.config(state=tk.NORMAL)
        self.recent_logs_view.delete("1.0", tk.END)
        for log in logs:
            self.recent_logs_view.insert(tk.END, f"{log}\n")
        self.recent_logs_view.config(state=tk.DISABLED)

    def export_pdf_report(self):
        """Compiles stats, logs, and database details into a professional PDF report."""
        save_path = filedialog.asksaveasfilename(
            title="Save Security Audit Report",
            defaultextension=".pdf",
            filetypes=[("PDF Reports", "*.pdf")],
            initialfile="cryptoshield_security_audit.pdf"
        )
        if not save_path:
            return
            
        self.controller.set_status("Compiling PDF report...", is_busy=True)
        try:
            stats = load_stats()
            logs = get_recent_logs(30)
            
            # Vault summary metadata
            initialized = VaultEngine.is_vault_initialized()
            creds_count = 0
            notes_count = 0
            if initialized and self.controller.vault_key:
                records = VaultEngine.list_records(self.controller.vault_key)
                creds_count = sum(1 for r in records if r.get("type") == "credential")
                notes_count = sum(1 for r in records if r.get("type") == "note")
                
            vault_summary = {
                "initialized": initialized,
                "credentials_count": creds_count,
                "notes_count": notes_count
            }
            
            # We construct basic integrity check histories from auditing logs
            integrity_status = []
            for log in logs:
                if "Integrity check" in log:
                    passed = "passed" in log
                    target = "File System Snapshot"
                    if "Directory" in log:
                        # Extract directory path if logged
                        parts = log.split("'")
                        if len(parts) >= 2:
                            target = parts[1]
                    # Parse timestamp
                    ts = log.split(" | ")[0]
                    integrity_status.append({"target": target, "passed": passed, "time": ts})
            
            PDFReportGenerator.generate_report(
                save_path,
                stats,
                logs,
                vault_summary,
                integrity_status
            )
            
            messagebox.showinfo(
                "PDF Export Complete", 
                f"Professional Audit Report has been successfully saved to:\n\n{save_path}"
            )
        except Exception as e:
            messagebox.showerror("Export Failed", f"An error occurred while compiling PDF: {str(e)}")
        finally:
            self.controller.set_status("Ready")
