import os
import tkinter as tk
import ttkbootstrap as tb
from ttkbootstrap.constants import *
from typing import Dict, Type
import time

from cryptoshield.config import load_settings, save_settings
from cryptoshield.logger import get_recent_logs, log_event
from cryptoshield.utils.i18n import translate, set_global_language

class CryptoShieldApp(tb.Window):
    """
    Main Application Window for CryptoShield Pro.
    Manages navigation, page switching, status bar updates, and real-time audit logging.
    """
    def __init__(self):
        # Load user settings for theme
        self.settings = load_settings()
        set_global_language(self.settings.get("language", "en"))
        
        # Initialize ttkbootstrap Window
        super().__init__(
            title="CryptoShield Pro - Cryptographic Security Suite",
            themename=self.settings.get("theme", "cyborg"),
            size=(1150, 780),
            resizable=(True, True)
        )
        
        # Keep track of active state and page cache
        self.pages: Dict[str, tb.Frame] = {}
        self.active_page_name: str = ""
        self.vault_key: bytes = None # Initialized when user unlocks Vault
        
        # Setup modern dark grid styling
        self.setup_ui_layout()
        
        # Set window icon if available (fallback gracefully)
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        
        # Log launch
        log_event("CryptoShield Pro started successfully.")
        
        # Initial navigation to Dashboard
        self.navigate("dashboard")
        
        # Start periodic log updating
        self.poll_logs()

    def setup_ui_layout(self):
        """Constructs the sidebar, content panels, status bar, and log view."""
        # Top Header Bar
        header = tb.Frame(self, height=50, bootstyle="secondary")
        header.pack(side=TOP, fill=X)
        header.pack_propagate(False)
        
        title_lbl = tb.Label(
            header, 
            text="🛡️ CRYPTOSHIELD PRO", 
            font=("Helvetica", 14, "bold"), 
            bootstyle="inverse-secondary"
        )
        title_lbl.pack(side=LEFT, padx=15, pady=10)
        
        subtitle_lbl = tb.Label(
            header,
            text="Enterprise-Grade Cryptographic Toolkit",
            font=("Helvetica", 9, "italic"),
            bootstyle="inverse-secondary",
            foreground="#8B949E"
        )
        subtitle_lbl.pack(side=LEFT, pady=13)

        # Main Workspace Container
        workspace = tb.Frame(self)
        workspace.pack(side=TOP, fill=BOTH, expand=True)

        # 1. SIDEBAR NAVIGATION
        self.sidebar = tb.Frame(workspace, width=220, bootstyle="dark", padding=10)
        self.sidebar.pack(side=LEFT, fill=Y)
        self.sidebar.pack_propagate(False)
        
        # 2. CENTRAL CONTENT PANEL
        self.content_container = tb.Frame(workspace, padding=15)
        self.content_container.pack(side=LEFT, fill=BOTH, expand=True)
        
        # 3. BOTTOM AUDIT LOG PANEL
        log_panel = tb.LabelFrame(self, text="🛡️ SYSTEM SECURITY AUDIT STREAM (REAL-TIME)", padding=10, bootstyle="dark")
        log_panel.pack(side=TOP, fill=X, padx=15, pady=(5, 5))
        
        # Styled scrolled text widget for logging
        self.log_text = tk.Text(
            log_panel, 
            height=6, 
            font=("Consolas", 9), 
            bg="#06090F", 
            fg="#00FFCD", 
            insertbackground="white",
            relief=tk.FLAT,
            state=tk.DISABLED
        )
        self.log_text.pack(side=LEFT, fill=BOTH, expand=True)
        
        # Scrollbar for log stream
        log_scroll = tb.Scrollbar(log_panel, orient=VERTICAL, command=self.log_text.yview)
        log_scroll.pack(side=RIGHT, fill=Y)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        
        # Tags for log levels coloring
        self.log_text.tag_config("INFO", foreground="#00B4D8")
        self.log_text.tag_config("WARNING", foreground="#FFB703")
        self.log_text.tag_config("ERROR", foreground="#E63946")
        self.log_text.tag_config("CRITICAL", foreground="#D90429", background="#2b0004")

        # 4. STATUS BAR
        self.status_bar = tb.Frame(self, height=25, bootstyle="dark")
        self.status_bar.pack(side=BOTTOM, fill=X)
        self.status_bar.pack_propagate(False)
        
        self.status_lbl = tb.Label(
            self.status_bar, 
            text="Ready", 
            font=("Helvetica", 9), 
            bootstyle="inverse-dark"
        )
        self.status_lbl.pack(side=LEFT, padx=10, pady=2)
        
        self.theme_lbl = tb.Label(
            self.status_bar,
            text=f"Theme: {self.settings.get('theme')}",
            font=("Helvetica", 8),
            bootstyle="inverse-dark",
            foreground="#8B949E"
        )
        self.theme_lbl.pack(side=RIGHT, padx=15, pady=2)
        
        # Load sidebar buttons
        self.create_sidebar_buttons()

    def create_sidebar_buttons(self):
        """Creates navigation items dynamically with support for translation labels."""
        # Clear any existing buttons
        for widget in self.sidebar.winfo_children():
            widget.destroy()
            
        nav_items = [
            ("dashboard", "Dashboard", "📊"),
            ("aes", "AES Encryption", "🔒"),
            ("rsa", "RSA Encryption", "🔑"),
            ("hash", "SHA Hashing", "🔏"),
            ("signature", "Digital Signatures", "✒️"),
            ("hybrid", "Hybrid Encryption", "⚙️"),
            ("integrity", "Integrity Checker", "🛡️"),
            ("vault", "Secure Vault", "💼"),
            ("comparison", "Algorithm Comparison", "📉"),
            ("settings", "Settings", "🛠️"),
            ("about", "About", "ℹ️"),
        ]
        
        self.sidebar_buttons = {}
        for route, label, icon in nav_items:
            # Let's read translated values
            trans_lbl = translate(route.lower()) if route.lower() != "signature" else translate("digital_signatures")
            btn = tb.Button(
                self.sidebar,
                text=f"{icon} {trans_lbl}",
                bootstyle="dark-link",
                padding=(12, 8),
                command=lambda r=route: self.navigate(r)
            )
            btn.pack(fill=X, pady=2)
            self.sidebar_buttons[route] = btn

    def set_status(self, text: str, is_busy: bool = False):
        """Sets the application status message."""
        prefix = "⚡ " if is_busy else "Ready | "
        self.status_lbl.config(text=f"{prefix}{text}")
        if is_busy:
            self.update_idletasks()

    def navigate(self, page_name: str):
        """Swaps the current page in the central container with the selected view."""
        if self.active_page_name == page_name:
            return
            
        self.set_status(f"Opening {page_name}...")
        
        # Clear previous page highlights
        for name, btn in self.sidebar_buttons.items():
            if name == page_name:
                btn.config(bootstyle="primary-outline")
            else:
                btn.config(bootstyle="dark-link")
                
        # Hide active page
        if self.active_page_name and self.active_page_name in self.pages:
            self.pages[self.active_page_name].pack_forget()
            
        # Instantiate page on demand or retrieve from cache
        if page_name not in self.pages:
            self.pages[page_name] = self.create_page_instance(page_name)
            
        # Refresh dynamic content if pages have refresh methods
        page = self.pages[page_name]
        if hasattr(page, "refresh"):
            page.refresh()
            
        # Display page
        page.pack(fill=BOTH, expand=True)
        self.active_page_name = page_name
        self.set_status("Ready")

    def create_page_instance(self, page_name: str) -> tb.Frame:
        """Helper to dynamically instantiate views based on route name."""
        # Lazily import pages to prevent circular dependency
        from cryptoshield.gui.pages.dashboard import DashboardPage
        from cryptoshield.gui.pages.aes_page import AESPage
        from cryptoshield.gui.pages.rsa_page import RSAPage
        from cryptoshield.gui.pages.hash_page import HashPage
        from cryptoshield.gui.pages.signature_page import SignaturePage
        from cryptoshield.gui.pages.hybrid_page import HybridPage
        from cryptoshield.gui.pages.integrity_page import IntegrityPage
        from cryptoshield.gui.pages.vault_page import VaultPage
        from cryptoshield.gui.pages.comparison_page import ComparisonPage
        from cryptoshield.gui.pages.settings_page import SettingsPage
        from cryptoshield.gui.pages.about_page import AboutPage
        
        registry: Dict[str, Type[tb.Frame]] = {
            "dashboard": DashboardPage,
            "aes": AESPage,
            "rsa": RSAPage,
            "hash": HashPage,
            "signature": SignaturePage,
            "hybrid": HybridPage,
            "integrity": IntegrityPage,
            "vault": VaultPage,
            "comparison": ComparisonPage,
            "settings": SettingsPage,
            "about": AboutPage
        }
        
        if page_name in registry:
            return registry[page_name](self.content_container, self)
        else:
            # Fallback
            fallback = tb.Frame(self.content_container)
            lbl = tb.Label(fallback, text=f"Page '{page_name}' not implemented yet.", font=("Helvetica", 14))
            lbl.pack(pady=50)
            return fallback

    def poll_logs(self):
        """Polls new log entries from the file and appends them to the log stream."""
        logs = get_recent_logs(20)
        self.log_text.config(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        
        for log in logs:
            parts = log.split(" | ")
            if len(parts) >= 3:
                ts, level_raw, msg = parts[0], parts[1], parts[2]
                level = level_raw.strip("[]")
                self.log_text.insert(tk.END, f"{ts} | ", "normal")
                self.log_text.insert(tk.END, f"[{level}]", level)
                self.log_text.insert(tk.END, f" | {msg}\n", "normal")
            else:
                self.log_text.insert(tk.END, f"{log}\n", "normal")
                
        self.log_text.see(tk.END)
        self.log_text.config(state=tk.DISABLED)
        
        # Schedule next update in 2.5 seconds
        self.after(2500, self.poll_logs)

    def change_theme(self, new_theme: str):
        """Applies a new ttkbootstrap theme and saves choice to settings."""
        self.settings["theme"] = new_theme
        save_settings(self.settings)
        self.style.theme_use(new_theme)
        self.theme_lbl.config(text=f"Theme: {new_theme}")
        
    def change_language(self, lang_code: str):
        """Updates translations across the application."""
        self.settings["language"] = lang_code
        save_settings(self.settings)
        set_global_language(lang_code)
        
        # Redraw sidebar to refresh button text
        self.create_sidebar_buttons()
        # Refresh current page view
        if self.active_page_name in self.pages:
            self.pages[self.active_page_name].refresh()

    def on_close(self):
        """Clean closure of database connections or state tasks."""
        # Wiping decrypted keys in memory
        self.vault_key = None
        log_event("CryptoShield Pro closed.")
        self.destroy()
