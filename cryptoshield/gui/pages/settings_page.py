import tkinter as tk
import ttkbootstrap as tb
from ttkbootstrap.constants import *
from tkinter import messagebox
from pathlib import Path

from cryptoshield.config import load_settings, save_settings, LOGS_DIR, STATS_FILE, SETTINGS_FILE, VAULT_DB_FILE
from cryptoshield.logger import log_event, LOG_FILE
from cryptoshield.utils.i18n import translate, set_global_language

class SettingsPage(tb.Frame):
    """
    Settings view allowing custom styling theme adjustments, language changes,
    and administrative cleaning (logs clearing / vault databases resets).
    """
    def __init__(self, parent, controller):
        super().__init__(parent, padding=10)
        self.controller = controller
        
        self.setup_ui()
        
    def setup_ui(self):
        # Configure layout (1 column, scrolling not needed since small)
        self.columnconfigure(0, weight=1)
        
        # 1. Customization Frame
        custom_frame = tb.LabelFrame(self, text="🛠️ LOOK & FEEL CUSTOMIZATION", padding=15)
        custom_frame.pack(fill=X, side=TOP, pady=(0, 15))
        
        # Theme switching dropdown
        tb.Label(custom_frame, text="Active Visual Theme:").grid(row=0, column=0, sticky=W, pady=8)
        self.theme_var = tk.StringVar(value=self.controller.settings.get("theme", "cyborg"))
        
        themes = ["cyborg", "darkly", "superhero", "solar", "flatly", "journal", "cosmo"]
        self.theme_dropdown = tb.Combobox(custom_frame, textvariable=self.theme_var, values=themes, state="readonly", width=15)
        self.theme_dropdown.grid(row=0, column=1, sticky=W, pady=8, padx=10)
        tb.Button(custom_frame, text="Apply Theme", bootstyle="primary-sm", command=self.apply_theme_action).grid(row=0, column=2, sticky=W, pady=8)
        
        # Language Switcher
        tb.Label(custom_frame, text="Application Language:").grid(row=1, column=0, sticky=W, pady=8)
        self.lang_var = tk.StringVar(value=self.controller.settings.get("language", "en"))
        
        lang_opts = [("English", "en"), ("Español", "es"), ("Français", "fr")]
        lang_opts_frame = tb.Frame(custom_frame)
        lang_opts_frame.grid(row=1, column=1, columnspan=2, sticky=W, pady=8, padx=10)
        for label, val in lang_opts:
            tb.Radiobutton(lang_opts_frame, text=label, variable=self.lang_var, value=val, command=self.apply_language_action).pack(side=LEFT, padx=10)

        # 2. Administrative Settings Frame
        admin_frame = tb.LabelFrame(self, text="⚠️ AUDIT & DATA MAINTENANCE", padding=15)
        admin_frame.pack(fill=X, side=TOP, pady=(0, 15))
        
        # Clear Logs
        tb.Label(admin_frame, text="Clear Security logs history:").grid(row=0, column=0, sticky=W, pady=8)
        tb.Button(admin_frame, text="Wipe Security Logs", bootstyle="danger-outline-sm", command=self.clear_logs_action).grid(row=0, column=1, sticky=W, pady=8, padx=10)
        
        # Reset Stats
        tb.Label(admin_frame, text="Reset Statistics Counters:").grid(row=1, column=0, sticky=W, pady=8)
        tb.Button(admin_frame, text="Reset Stats File", bootstyle="danger-outline-sm", command=self.reset_stats_action).grid(row=1, column=1, sticky=W, pady=8, padx=10)
        
        # Clear Database
        tb.Label(admin_frame, text="Wipe Secure Vault Database:").grid(row=2, column=0, sticky=W, pady=8)
        tb.Button(admin_frame, text="Permanently Wipe Vault DB", bootstyle="danger-sm", command=self.wipe_database_action).grid(row=2, column=1, sticky=W, pady=8, padx=10)
        
        admin_frame.columnconfigure(0, weight=1)

    def apply_theme_action(self):
        new_theme = self.theme_var.get()
        self.controller.change_theme(new_theme)
        log_event(f"Applied visual theme choice: {new_theme}")
        self.controller.set_status(f"Theme changed to {new_theme}.")

    def apply_language_action(self):
        lang = self.lang_var.get()
        self.controller.change_language(lang)
        log_event(f"Applied localized language choice: {lang}")
        self.controller.set_status(f"Language changed to {lang}.")
        messagebox.showinfo("Language Updated", translate("settings_saved"))

    def clear_logs_action(self):
        choice = messagebox.askyesno("Confirm Action", "Are you sure you want to permanently clear the audit logs history?")
        if choice:
            try:
                # Wiping file content
                with open(LOG_FILE, "w", encoding="utf-8") as f:
                    f.write("")
                log_event("Audit logs cleared by administrative action.")
                self.controller.set_status("Logs wiped.")
                messagebox.showinfo("Success", "Security logs wiped successfully.")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to wipe logs:\n{str(e)}")

    def reset_stats_action(self):
        choice = messagebox.askyesno("Confirm Action", "Are you sure you want to reset all dashboard counters to 0?")
        if choice:
            try:
                if STATS_FILE.exists():
                    STATS_FILE.unlink()
                log_event("Dashboard stats reset by administrative action.")
                self.controller.set_status("Stats reset.")
                messagebox.showinfo("Success", "Counters reset successfully.")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to reset stats:\n{str(e)}")

    def wipe_database_action(self):
        choice = messagebox.askyesno(
            "CRITICAL: Wipe Database", 
            "WARNING: This will permanently delete your Secure Vault Database file. All saved credentials and notes will be lost forever!\n\n"
            "Do you wish to proceed?", 
            icon="warning"
        )
        if choice:
            try:
                self.controller.vault_key = None # Wipe key
                if VAULT_DB_FILE.exists():
                    VAULT_DB_FILE.unlink()
                log_event("Vault Database wiped by administrative action.", "critical")
                self.controller.set_status("Vault database wiped.")
                messagebox.showinfo("Wiped", "The secure vault database has been permanently deleted.")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to delete DB file:\n{str(e)}")

    def refresh(self):
        """Refreshes selections when navigated to Settings page."""
        self.theme_var.set(self.controller.settings.get("theme", "cyborg"))
        self.lang_var.set(self.controller.settings.get("language", "en"))
