import tkinter as tk
import ttkbootstrap as tb
from ttkbootstrap.constants import *
from tkinter import filedialog, messagebox
import time

from cryptoshield.crypto.integrity import IntegrityChecker
from cryptoshield.logger import log_event

class IntegrityPage(tb.Frame):
    """
    Integrity Checker Page view. Supports folder scanning, creation of hash baseline JSONs,
    and verifying current file systems against baselines with color-coded alerts.
    """
    def __init__(self, parent, controller):
        super().__init__(parent, padding=10)
        self.controller = controller
        
        self.loaded_baseline = None
        self.loaded_baseline_path = ""
        
        self.setup_ui()
        
    def setup_ui(self):
        # Configure layout (2 columns)
        self.columnconfigure(0, weight=1)
        self.columnconfigure(1, weight=1)
        
        # --- LEFT PANEL: CONTROLS & SNAPSHOTS ---
        left_panel = tb.LabelFrame(self, text="🛡️ DIRECTORY INTEGRITY MANAGEMENT", padding=12)
        left_panel.grid(row=0, column=0, sticky=NSEW, padx=(0, 10))
        
        tb.Label(left_panel, text="Step 1: Select Target Folder to Monitor:").pack(anchor=W, pady=2)
        dir_select = tb.Frame(left_panel)
        dir_select.pack(fill=X, pady=2)
        self.dir_entry = tb.Entry(dir_select, font=("Helvetica", 9))
        self.dir_entry.pack(side=LEFT, fill=X, expand=True, padx=(0, 5))
        tb.Button(dir_select, text="Browse", bootstyle="secondary", command=self.browse_directory).pack(side=RIGHT)
        
        # Save snapshot
        tb.Label(left_panel, text="Step 2: Initialize / Save Baseline Snapshot:").pack(anchor=W, pady=(15, 2))
        tb.Button(left_panel, text="💾 Generate & Save Baseline", bootstyle="success", command=self.generate_baseline_action).pack(fill=X, pady=5)
        
        # Load snapshot
        tb.Label(left_panel, text="Step 3: Load Existing Baseline File to Compare:").pack(anchor=W, pady=(15, 2))
        self.baseline_lbl_var = tk.StringVar(value="Baseline: None Loaded")
        tb.Label(left_panel, textvariable=self.baseline_lbl_var, font=("Helvetica", 9, "italic"), foreground="#8B949E").pack(anchor=W, pady=2)
        tb.Button(left_panel, text="📂 Load Baseline Snapshot", bootstyle="info-outline", command=self.load_baseline_action).pack(fill=X, pady=5)
        
        # Verify Folder
        tb.Label(left_panel, text="Step 4: Execute Integrity Audit:").pack(anchor=W, pady=(15, 2))
        tb.Button(left_panel, text="⚡ Run Integrity Audit", bootstyle="primary", command=self.verify_directory_action).pack(fill=X, pady=5)

        # --- RIGHT PANEL: DETAILED AUDIT AUDITS ---
        right_panel = tb.LabelFrame(self, text="📊 INTEGRITY AUDIT RESULTS", padding=12)
        right_panel.grid(row=0, column=1, sticky=NSEW)
        
        # Summary Box
        self.summary_container = tb.Frame(right_panel, padding=10, bootstyle="secondary")
        self.summary_container.pack(fill=X, pady=(0, 10))
        self.summary_lbl = tb.Label(
            self.summary_container, 
            text="STATUS: NO SCAN RUN YET", 
            font=("Helvetica", 10, "bold"),
            bootstyle="inverse-secondary",
            anchor=CENTER
        )
        self.summary_lbl.pack(fill=X)
        
        # Detailed scrollable list for items
        tb.Label(right_panel, text="Audited Files Log:").pack(anchor=W, pady=2)
        
        list_container = tb.Frame(right_panel)
        list_container.pack(fill=BOTH, expand=True)
        
        # Set up a Text box with tags for scrolling results
        self.result_log = tk.Text(
            list_container,
            font=("Consolas", 9),
            bg="#06090F",
            fg="#FFFFFF",
            relief=tk.FLAT,
            state=tk.DISABLED
        )
        self.result_log.pack(side=LEFT, fill=BOTH, expand=True)
        
        scroll = tb.Scrollbar(list_container, orient=VERTICAL, command=self.result_log.yview)
        scroll.pack(side=RIGHT, fill=Y)
        self.result_log.configure(yscrollcommand=scroll.set)
        
        # Tags for files output coloring
        self.result_log.tag_config("MATCH", foreground="#06D6A0") # green
        self.result_log.tag_config("MODIFIED", foreground="#EF476F", background="#2b0005") # red
        self.result_log.tag_config("DELETED", foreground="#FFB703") # orange
        self.result_log.tag_config("UNTRACKED", foreground="#00B4D8") # blue

    def browse_directory(self):
        path = filedialog.askdirectory(title="Select Folder to Audit")
        if path:
            self.dir_entry.delete(0, tk.END)
            self.dir_entry.insert(0, path)

    def generate_baseline_action(self):
        dir_path = self.dir_entry.get().strip()
        if not dir_path:
            messagebox.showerror("Error", "Please select a target folder first.")
            return
            
        save_path = filedialog.asksaveasfilename(
            title="Save Directory Baseline Snapshot",
            defaultextension=".baseline.json",
            filetypes=[("Baseline Configurations", "*.baseline.json")]
        )
        if not save_path:
            return
            
        self.controller.set_status("Scanning files to build baseline...", is_busy=True)
        try:
            baseline = IntegrityChecker.generate_baseline(dir_path)
            IntegrityChecker.save_baseline(baseline, save_path)
            
            # Pre-load this baseline automatically
            self.loaded_baseline = baseline
            self.loaded_baseline_path = save_path
            self.baseline_lbl_var.set(f"Baseline: {save_path.split('/')[-1]}")
            
            self.controller.set_status("Baseline created.")
            messagebox.showinfo("Success", f"Integrity baseline saved successfully with {len(baseline)} files.")
        except Exception as e:
            self.controller.set_status("Baseline generation failed")
            messagebox.showerror("Baseline Error", str(e))

    def load_baseline_action(self):
        load_path = filedialog.askopenfilename(
            title="Load Baseline snapshot File",
            filetypes=[("Baseline Configurations", "*.baseline.json")]
        )
        if load_path:
            try:
                baseline = IntegrityChecker.load_baseline(load_path)
                self.loaded_baseline = baseline
                self.loaded_baseline_path = load_path
                self.baseline_lbl_var.set(f"Baseline: {load_path.split('/')[-1]}")
                self.controller.set_status("Baseline snapshot loaded.")
            except Exception as e:
                messagebox.showerror("Load Error", f"Failed to load baseline snapshot:\n{str(e)}")

    def verify_directory_action(self):
        dir_path = self.dir_entry.get().strip()
        
        if not dir_path:
            messagebox.showerror("Audit Failed", "Please browse and select the target folder first.")
            return
        if not self.loaded_baseline:
            messagebox.showerror("Audit Failed", "Please load a baseline snapshot file first.")
            return
            
        self.controller.set_status("Auditing folder integrity...", is_busy=True)
        try:
            results, is_tampered = IntegrityChecker.verify_directory(dir_path, self.loaded_baseline)
            
            # Update visual header banner
            if is_tampered:
                self.summary_container.config(bootstyle="danger")
                self.summary_lbl.config(
                    text="🚨 TAMPERING ALERT: SCAN MISMATCH DETECTED!", 
                    bootstyle="inverse-danger"
                )
                # Sound or visual popups
                messagebox.showwarning(
                    "Tampering Warning", 
                    f"Integrity check failed! Modified or deleted files detected in monitored folder:\n\n"
                    f"Modified: {len(results['modified'])}\n"
                    f"Deleted: {len(results['deleted'])}\n"
                    f"Please audit the files logged on the right."
                )
            else:
                self.summary_container.config(bootstyle="success")
                self.summary_lbl.config(
                    text="✓ DIRECTORY INTEGRITY VERIFIED (PASS)", 
                    bootstyle="inverse-success"
                )
            
            # Print detailed logs to text area
            self.result_log.config(state=tk.NORMAL)
            self.result_log.delete("1.0", tk.END)
            
            self.result_log.insert(tk.END, f"Integrity Scan Run: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            self.result_log.insert(tk.END, f"==========================================\n\n")
            
            # 1. Modified
            if results["modified"]:
                self.result_log.insert(tk.END, f"[!] MODIFIED FILES ({len(results['modified'])}):\n", "normal")
                for item in results["modified"]:
                    self.result_log.insert(
                        tk.END, 
                        f"  ✖ {item['path']}\n    ├─ Baseline: {item['original'][:32]}...\n    └─ Current : {item['current'][:32]}...\n", 
                        "MODIFIED"
                    )
                self.result_log.insert(tk.END, "\n")
                
            # 2. Deleted
            if results["deleted"]:
                self.result_log.insert(tk.END, f"[-] DELETED FILES ({len(results['deleted'])}):\n", "normal")
                for path in results["deleted"]:
                    self.result_log.insert(tk.END, f"  ✖ {path} (Missing from baseline)\n", "DELETED")
                self.result_log.insert(tk.END, "\n")
                
            # 3. Untracked
            if results["untracked"]:
                self.result_log.insert(tk.END, f"[+] UNTRACKED NEW FILES ({len(results['untracked'])}):\n", "normal")
                for path in results["untracked"]:
                    self.result_log.insert(tk.END, f"  ✚ {path} (Untracked)\n", "UNTRACKED")
                self.result_log.insert(tk.END, "\n")
                
            # 4. Matching
            if results["matching"]:
                self.result_log.insert(tk.END, f"[✓] MATCHING SECURE FILES ({len(results['matching'])}):\n", "normal")
                for path in results["matching"]:
                    self.result_log.insert(tk.END, f"  ✔ {path}\n", "MATCH")
                    
            self.result_log.config(state=tk.DISABLED)
            self.controller.set_status("Integrity audit complete.")
        except Exception as e:
            self.controller.set_status("Integrity check error")
            messagebox.showerror("Audit Error", str(e))

    def refresh(self):
        """Standard refresh hook."""
        pass
