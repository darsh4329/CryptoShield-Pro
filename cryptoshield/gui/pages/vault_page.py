import tkinter as tk
import ttkbootstrap as tb
from ttkbootstrap.constants import *
from tkinter import messagebox
from typing import Dict, Any, List

from cryptoshield.crypto.vault import VaultEngine
from cryptoshield.utils.password_analyzer import PasswordAnalyzer
from cryptoshield.logger import log_event

class VaultPage(tb.Frame):
    """
    Secure Vault view. Prompts for master password verification
    before loading the credentials data manager list.
    """
    def __init__(self, parent, controller):
        super().__init__(parent)
        self.controller = controller
        
        self.active_records: List[Dict[str, Any]] = []
        self.selected_record: Dict[str, Any] = None
        
        # Sub-frames for different views
        self.lock_view = tb.Frame(self)
        self.main_view = tb.Frame(self)
        
        self.refresh_vault_state()
        
    def refresh_vault_state(self):
        """Displays either the Lock screen or the Vault manager list depending on auth key state."""
        # Clean current container views
        for widget in self.winfo_children():
            widget.pack_forget()
            
        if self.controller.vault_key:
            # Unlocked! Load vault manager interface
            self.setup_main_view()
            self.main_view.pack(fill=BOTH, expand=True)
            self.refresh_records_list()
        else:
            # Locked! Show login/init screens
            self.setup_lock_view()
            self.lock_view.pack(fill=BOTH, expand=True)

    def setup_lock_view(self):
        """Builds lock screen with password inputs and password complexity feedback."""
        for widget in self.lock_view.winfo_children():
            widget.destroy()
            
        self.lock_view.columnconfigure(0, weight=1)
        self.lock_view.rowconfigure(0, weight=1)
        
        form_frame = tb.LabelFrame(self.lock_view, text="💼 CRYPTOSHIELD SECURE VAULT ACCESS", padding=25)
        form_frame.grid(row=0, column=0)
        
        # Check if database is already set up
        is_initialized = VaultEngine.is_vault_initialized()
        
        if not is_initialized:
            # VAULT INITIALIZATION MODE
            tb.Label(
                form_frame, 
                text="Set up a Master Password to encrypt your Secure Vault.", 
                font=("Helvetica", 9, "italic"),
                foreground="#8B949E"
            ).pack(anchor=W, pady=(0, 15))
            
            tb.Label(form_frame, text="Choose Master Password:").pack(anchor=W, pady=3)
            self.pass_entry = tb.Entry(form_frame, show="*", width=35)
            self.pass_entry.pack(anchor=W, pady=5)
            
            # Interactive password strength gauge
            self.strength_lbl = tb.Label(form_frame, text="Strength: Empty", font=("Helvetica", 8, "bold"))
            self.strength_lbl.pack(anchor=W, pady=2)
            
            self.strength_bar = tb.Progressbar(form_frame, bootstyle="danger", length=220, mode="determinate")
            self.strength_bar.pack(anchor=W, pady=5)
            
            # Bind key release event for live strength feedback
            self.pass_entry.bind("<KeyRelease>", self.on_password_change)
            
            tb.Label(form_frame, text="Confirm Password:").pack(anchor=W, pady=3)
            self.conf_entry = tb.Entry(form_frame, show="*", width=35)
            self.conf_entry.pack(anchor=W, pady=5)
            
            tb.Button(form_frame, text="💾 Initialize Vault DB", bootstyle="success", command=self.initialize_vault_action).pack(fill=X, pady=15)
        else:
            # VAULT UNLOCK MODE
            tb.Label(
                form_frame, 
                text="Decrypt database using your master credential key.", 
                font=("Helvetica", 9, "italic"),
                foreground="#8B949E"
            ).pack(anchor=W, pady=(0, 15))
            
            tb.Label(form_frame, text="Enter Master Password:").pack(anchor=W, pady=3)
            self.unlock_entry = tb.Entry(form_frame, show="*", width=35)
            self.unlock_entry.pack(anchor=W, pady=5)
            self.unlock_entry.focus()
            
            # Bind Enter key to unlock
            self.unlock_entry.bind("<Return>", lambda event: self.unlock_vault_action())
            
            tb.Button(form_frame, text="🔓 Unlock Credentials Vault", bootstyle="primary", command=self.unlock_vault_action).pack(fill=X, pady=15)

    def on_password_change(self, event):
        """Callback to show real-time strength bar for vault master password creation."""
        pw = self.pass_entry.get()
        analysis = PasswordAnalyzer.analyze(pw)
        
        # Update progressbar
        score = analysis["score"] # 0 to 4
        self.strength_bar.config(value=(score + 1) * 20)
        
        # Colors / rating mapping
        self.strength_lbl.config(text=f"Strength: {analysis['rating']} (Entropy: {analysis['entropy_bits']} bits)", foreground=analysis["color"])
        
        # Gauge visual color styles
        if score <= 1:
            self.strength_bar.config(bootstyle="danger")
        elif score == 2:
            self.strength_bar.config(bootstyle="warning")
        else:
            self.strength_bar.config(bootstyle="success")

    def initialize_vault_action(self):
        pw = self.pass_entry.get()
        conf = self.conf_entry.get()
        
        if not pw:
            messagebox.showerror("Error", "Password cannot be empty.")
            return
        if pw != conf:
            messagebox.showerror("Error", "Confirm password does not match.")
            return
            
        # Ensure password is not weak
        analysis = PasswordAnalyzer.analyze(pw)
        if analysis["score"] < 2:
            # Prompt user to choose a stronger password but don't hard block
            choice = messagebox.askyesno(
                "Weak Password Alert", 
                "Your chosen master password is Weak. For maximum security, we recommend at least a Medium strength rating.\n\n"
                "Are you sure you want to proceed with this password?"
            )
            if not choice:
                return
                
        try:
            VaultEngine.initialize_vault(pw)
            messagebox.showinfo("Vault Configured", "Vault database successfully initialized!\nYou can now log in.")
            self.refresh_vault_state()
        except Exception as e:
            messagebox.showerror("Initialization Failed", f"Database error:\n{str(e)}")

    def unlock_vault_action(self):
        pw = self.unlock_entry.get()
        if not pw:
            messagebox.showerror("Login Error", "Enter password.")
            return
            
        self.controller.set_status("Verifying Vault credentials...", is_busy=True)
        key = VaultEngine.unlock_vault(pw)
        
        if key:
            self.controller.vault_key = key
            self.controller.set_status("Vault unlocked.")
            self.refresh_vault_state()
        else:
            self.controller.set_status("Access Denied: Incorrect Master Password")
            messagebox.showerror("Unlock Failed", "Incorrect Master Password. Access Denied.")

    def setup_main_view(self):
        """Constructs the CRUD interface with search filter and listing details panel."""
        for widget in self.main_view.winfo_children():
            widget.destroy()
            
        self.main_view.columnconfigure(0, weight=3)
        self.main_view.columnconfigure(1, weight=4)
        self.main_view.rowconfigure(0, weight=1)
        
        # --- LEFT SIDE: LISTING TABLE & SEARCH ---
        left_panel = tb.Frame(self.main_view, padding=5)
        left_panel.grid(row=0, column=0, sticky=NSEW)
        
        # Search & Add controls
        search_frame = tb.Frame(left_panel)
        search_frame.pack(fill=X, pady=(0, 10))
        
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *args: self.refresh_records_list())
        self.search_entry = tb.Entry(search_frame, textvariable=self.search_var, font=("Helvetica", 9), placeholder="Search Vault...")
        self.search_entry.pack(side=LEFT, fill=X, expand=True, padx=(0, 5))
        
        tb.Button(search_frame, text="🔒 Lock Vault", bootstyle="warning-outline-sm", command=self.lock_vault_session).pack(side=RIGHT)
        
        # Table list of records (Treeview)
        cols = ("Service/Title", "Type", "Username")
        self.records_tree = tb.Treeview(left_panel, columns=cols, show="headings", height=15, bootstyle="secondary")
        self.records_tree.pack(fill=BOTH, expand=True)
        
        # Configure headings
        self.records_tree.heading("Service/Title", text="SERVICE / NOTE", anchor=W)
        self.records_tree.heading("Type", text="TYPE", anchor=CENTER)
        self.records_tree.heading("Username", text="USERNAME", anchor=W)
        
        self.records_tree.column("Service/Title", width=120)
        self.records_tree.column("Type", width=70, anchor=CENTER)
        self.records_tree.column("Username", width=100)
        
        self.records_tree.bind("<<TreeviewSelect>>", self.on_record_select)
        
        # CRUD operations panel
        crud_bar = tb.Frame(left_panel)
        crud_bar.pack(fill=X, pady=10)
        tb.Button(crud_bar, text="+ Add Account", bootstyle="success", command=self.add_credential_dialog).pack(side=LEFT, padx=3)
        tb.Button(crud_bar, text="+ Add Note", bootstyle="info", command=self.add_note_dialog).pack(side=LEFT, padx=3)
        tb.Button(crud_bar, text="Delete", bootstyle="danger-outline", command=self.delete_selected_action).pack(side=RIGHT, padx=3)

        # --- RIGHT SIDE: DETAILED VIEW PANEL ---
        self.right_panel = tb.LabelFrame(self.main_view, text="🔍 RECORD INSPECTOR", padding=15)
        self.right_panel.grid(row=0, column=1, sticky=NSEW, padx=(10, 0))
        
        self.setup_right_details_empty()

    def lock_vault_session(self):
        """Wipes derived vault key from RAM and returns back to Lock Screen."""
        self.controller.vault_key = None
        self.active_records = []
        self.selected_record = None
        self.controller.set_status("Vault locked.")
        self.refresh_vault_state()

    def setup_right_details_empty(self):
        """Renders initial state before an entry is selected from Treeview."""
        for widget in self.right_panel.winfo_children():
            widget.destroy()
            
        empty_lbl = tb.Label(
            self.right_panel, 
            text="Select an entry from the list\nto view details.", 
            font=("Helvetica", 10, "italic"),
            foreground="#8B949E",
            justify=CENTER
        )
        empty_lbl.pack(pady=100)

    def on_record_select(self, event):
        sel = self.records_tree.selection()
        if not sel:
            return
            
        # Get DB ID from selected item
        item_id = self.records_tree.item(sel[0], "values")[0]
        
        # Find matching item in active records
        # Wait, the Treeview index or tag can hold DB ID. Let's find it.
        # Treeview items can store the record dictionary directly as data
        # We can just iterate through active_records to match
        record = None
        for r in self.active_records:
            if str(r.get("id")) == str(item_id):
                record = r
                break
                
        if record:
            self.selected_record = record
            self.display_record_details(record)

    def display_record_details(self, record: Dict[str, Any]):
        """Builds details presentation block with dynamic passwords reveal sliders."""
        for widget in self.right_panel.winfo_children():
            widget.destroy()
            
        rectype = record.get("type", "credential")
        
        title_lbl = tb.Label(self.right_panel, text=record.get("title", "No Title"), font=("Helvetica", 14, "bold"), bootstyle="primary")
        title_lbl.pack(anchor=W, pady=(0, 10))
        
        # Dynamic rendering depending on type
        if rectype == "credential":
            # Username
            tb.Label(self.right_panel, text="Username:", font=("Helvetica", 9, "bold"), foreground=COLOR_TEXT_MUTED).pack(anchor=W, pady=(5, 1))
            tb.Label(self.right_panel, text=record.get("username", "-"), font=("Helvetica", 10)).pack(anchor=W, pady=(0, 5))
            
            # Password reveal card
            tb.Label(self.right_panel, text="Password:", font=("Helvetica", 9, "bold"), foreground=COLOR_TEXT_MUTED).pack(anchor=W, pady=(5, 1))
            self.pass_reveal_var = tk.StringVar(value="••••••••••••")
            self.pass_shown = False
            
            pw_frame = tb.Frame(self.right_panel)
            pw_frame.pack(fill=X, pady=(0, 5))
            
            self.pw_lbl = tb.Label(pw_frame, textvariable=self.pass_reveal_var, font=("Consolas", 10, "bold"), foreground="#00FFCD")
            self.pw_lbl.pack(side=LEFT)
            
            tb.Button(pw_frame, text="👁️ Reveal", bootstyle="secondary-link-sm", command=self.toggle_password_reveal).pack(side=LEFT, padx=10)
            tb.Button(pw_frame, text="📋 Copy", bootstyle="info-link-sm", command=self.copy_vault_password).pack(side=LEFT)
            
            # URL
            tb.Label(self.right_panel, text="Website URL:", font=("Helvetica", 9, "bold"), foreground=COLOR_TEXT_MUTED).pack(anchor=W, pady=(5, 1))
            url_str = record.get("url", "-")
            tb.Label(self.right_panel, text=url_str, font=("Helvetica", 10), foreground="#00B4D8").pack(anchor=W, pady=(0, 5))
            
        # Secure notes (both credential and note types can have it)
        notes_label_text = "Notes Content:" if rectype == "note" else "Additional Notes:"
        tb.Label(self.right_panel, text=notes_label_text, font=("Helvetica", 9, "bold"), foreground=COLOR_TEXT_MUTED).pack(anchor=W, pady=(5, 1))
        
        notes_box = tk.Text(
            self.right_panel,
            height=6,
            font=("Helvetica", 10),
            bg="#06090F",
            fg="#FFFFFF",
            relief=tk.FLAT
        )
        notes_box.insert(tk.END, record.get("notes", ""))
        notes_box.config(state=tk.DISABLED)
        notes_box.pack(fill=BOTH, expand=True, pady=5)
        
        # Action Edit record
        tb.Button(self.right_panel, text="🛠️ Edit Record", bootstyle="primary-outline", command=self.edit_selected_dialog).pack(fill=X, pady=10)

    def toggle_password_reveal(self):
        if not self.selected_record:
            return
        if self.pass_shown:
            self.pass_reveal_var.set("••••••••••••")
            self.pass_shown = False
        else:
            self.pass_reveal_var.set(self.selected_record.get("password", ""))
            self.pass_shown = True

    def copy_vault_password(self):
        if not self.selected_record:
            return
        self.clipboard_clear()
        self.clipboard_append(self.selected_record.get("password", ""))
        self.controller.set_status("Account password copied to clipboard.")

    def refresh_records_list(self):
        """Retrieves rows, filters them using search entries, and populates the Treeview."""
        # Clear rows
        for item in self.records_tree.get_children():
            self.records_tree.delete(item)
            
        if not self.controller.vault_key:
            return
            
        try:
            self.active_records = VaultEngine.list_records(self.controller.vault_key)
        except Exception as e:
            messagebox.showerror("Error", f"Failed to retrieve records:\n{str(e)}")
            return
            
        query = self.search_var.get().lower()
        
        for r in self.active_records:
            title = r.get("title", "")
            rectype = r.get("type", "credential")
            username = r.get("username", "")
            notes = r.get("notes", "")
            
            # Apply search filter
            if query and query not in title.lower() and query not in username.lower() and query not in notes.lower():
                continue
                
            self.records_tree.insert(
                "", 
                tk.END, 
                values=(r.get("id"), rectype.upper(), username if rectype == "credential" else "-")
            )
            
        # Re-set details panel
        self.setup_right_details_empty()

    def add_credential_dialog(self):
        """Shows Dialog/Popup Form to create credential."""
        self.show_record_form(mode="add", rectype="credential")

    def add_note_dialog(self):
        """Shows Dialog/Popup Form to create secure note."""
        self.show_record_form(mode="add", rectype="note")

    def edit_selected_dialog(self):
        if self.selected_record:
            self.show_record_form(mode="edit", rectype=self.selected_record["type"], record=self.selected_record)

    def show_record_form(self, mode="add", rectype="credential", record: Dict[str, Any] = None):
        """Renders popup window frame for CRUD modifications."""
        dialog = tb.Toplevel(self)
        dialog.title("Save Secure Record" if mode == "add" else "Edit Secure Record")
        dialog.geometry("400x480")
        dialog.resizable(False, False)
        dialog.grab_set() # Focus modal
        
        frame = tb.Frame(dialog, padding=20)
        frame.pack(fill=BOTH, expand=True)
        
        tb.Label(frame, text=f"SECURE {rectype.upper()} RECORD", font=("Helvetica", 11, "bold"), bootstyle="primary").pack(anchor=W, pady=(0, 15))
        
        # 1. Title/Service Name
        tb.Label(frame, text="Service Name / Title:").pack(anchor=W, pady=3)
        title_entry = tb.Entry(frame, width=35)
        title_entry.pack(fill=X, pady=2)
        if record:
            title_entry.insert(0, record.get("title", ""))
            
        # Username & Password (only for credentials)
        user_entry = None
        pass_entry = None
        url_entry = None
        
        if rectype == "credential":
            tb.Label(frame, text="Username:").pack(anchor=W, pady=3)
            user_entry = tb.Entry(frame, width=35)
            user_entry.pack(fill=X, pady=2)
            if record:
                user_entry.insert(0, record.get("username", ""))
                
            tb.Label(frame, text="Password:").pack(anchor=W, pady=3)
            pass_entry = tb.Entry(frame, width=35)
            pass_entry.pack(fill=X, pady=2)
            if record:
                pass_entry.insert(0, record.get("password", ""))
                
            tb.Label(frame, text="Website URL:").pack(anchor=W, pady=3)
            url_entry = tb.Entry(frame, width=35)
            url_entry.pack(fill=X, pady=2)
            if record:
                url_entry.insert(0, record.get("url", ""))
                
        # Notes
        tb.Label(frame, text="Notes Content:").pack(anchor=W, pady=3)
        notes_entry = tk.Text(frame, height=4, font=("Helvetica", 10), bg="#06090F", fg="#FFFFFF", insertbackground="white", relief=tk.FLAT)
        notes_entry.pack(fill=X, pady=2)
        if record:
            notes_entry.insert(tk.END, record.get("notes", ""))
            
        def save_action():
            title = title_entry.get().strip()
            if not title:
                messagebox.showerror("Error", "Title cannot be empty.", parent=dialog)
                return
                
            payload = {"title": title}
            if rectype == "credential":
                user = user_entry.get().strip()
                pw = pass_entry.get().strip()
                url = url_entry.get().strip()
                if not pw:
                    messagebox.showerror("Error", "Password cannot be empty.", parent=dialog)
                    return
                payload.update({"username": user, "password": pw, "url": url})
                
            payload["notes"] = notes_entry.get("1.0", tk.END).strip()
            
            try:
                if mode == "add":
                    VaultEngine.add_record(self.controller.vault_key, rectype, payload)
                else:
                    VaultEngine.update_record(self.controller.vault_key, record["id"], payload)
                    
                dialog.destroy()
                self.refresh_records_list()
            except Exception as e:
                messagebox.showerror("Failed", f"Database error:\n{str(e)}", parent=dialog)
                
        tb.Button(frame, text="💾 Save Record", bootstyle="success", command=save_action).pack(fill=X, pady=15)

    def delete_selected_action(self):
        sel = self.records_tree.selection()
        if not sel:
            messagebox.showwarning("Warning", "Please select a record to delete.")
            return
            
        # Get DB ID from selected item
        item_id = self.records_tree.item(sel[0], "values")[0]
        
        choice = messagebox.askyesno("Delete Record", "Are you sure you want to permanently delete this secure record?")
        if choice:
            try:
                VaultEngine.delete_record(int(item_id))
                self.refresh_records_list()
                self.controller.set_status("Record deleted.")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to delete:\n{str(e)}")

    def refresh(self):
        """Standard refresh hook."""
        self.refresh_vault_state()
