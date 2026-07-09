import tkinter as tk
import ttkbootstrap as tb
from ttkbootstrap.constants import *
from tkinter import filedialog, messagebox

from cryptoshield.crypto.hashing import HashEngine
from cryptoshield.logger import log_event

class HashPage(tb.Frame):
    """
    SHA Hashing Page view. Supports SHA-256 and SHA-512 text/file hashing
    with hash export capabilities.
    """
    def __init__(self, parent, controller):
        super().__init__(parent, padding=10)
        self.controller = controller
        
        self.setup_ui()
        
    def setup_ui(self):
        self.columnconfigure(0, weight=1)
        self.columnconfigure(1, weight=1)
        
        # --- LEFT PANEL: CONTROL CONFIG & FILE HASH ---
        left_panel = tb.Frame(self, padding=5)
        left_panel.grid(row=0, column=0, sticky=NSEW, padx=(0, 10))
        
        # 1. Config Frame
        cfg_frame = tb.LabelFrame(left_panel, text="⚙️ ALGORITHM SELECTOR", padding=12)
        cfg_frame.pack(fill=X, side=TOP, pady=(0, 15))
        
        self.algo_var = tk.StringVar(value="SHA-256")
        tb.Radiobutton(cfg_frame, text="SHA-256 (Secure)", variable=self.algo_var, value="SHA-256").pack(side=LEFT, padx=15, pady=5)
        tb.Radiobutton(cfg_frame, text="SHA-512 (Ultra Secure)", variable=self.algo_var, value="SHA-512").pack(side=LEFT, padx=15, pady=5)
        
        # 2. File Hashing Frame
        file_frame = tb.LabelFrame(left_panel, text="📁 FILE INTEGRITY SNAPSHOT HASH", padding=12)
        file_frame.pack(fill=BOTH, expand=True, side=TOP)
        
        tb.Label(file_frame, text="Select Target File:").pack(anchor=W, pady=2)
        
        select_frame = tb.Frame(file_frame)
        select_frame.pack(fill=X, pady=2)
        self.file_entry = tb.Entry(select_frame, font=("Helvetica", 9))
        self.file_entry.pack(side=LEFT, fill=X, expand=True, padx=(0, 5))
        tb.Button(select_frame, text="Browse", bootstyle="secondary", command=self.browse_file).pack(side=RIGHT)
        
        tb.Button(file_frame, text="Calculate File Hash", bootstyle="primary", command=self.hash_file_action).pack(fill=X, pady=15)
        
        # Metadata metrics
        self.metrics_var = tk.StringVar(value="Performance: -\nFile Size: -")
        tb.Label(file_frame, textvariable=self.metrics_var, foreground="#8B949E", font=("Helvetica", 9)).pack(anchor=W)

        # --- RIGHT PANEL: TEXT INPUT & HASH OUTPUT ---
        right_panel = tb.LabelFrame(self, text="📝 TEXT HASHING & DIGEST OUTPUT", padding=12)
        right_panel.grid(row=0, column=1, sticky=NSEW)
        
        tb.Label(right_panel, text="Plaintext Message:").pack(anchor=W, pady=2)
        self.text_input = tk.Text(right_panel, height=8, font=("Helvetica", 10), bg="#06090F", fg="#FFFFFF", insertbackground="white", relief=tk.FLAT)
        self.text_input.pack(fill=BOTH, expand=True, pady=2)
        
        tb.Button(right_panel, text="Calculate Text Hash", bootstyle="primary", command=self.hash_text_action).pack(fill=X, pady=10)
        
        tb.Label(right_panel, text="Calculated Digest:").pack(anchor=W, pady=(10, 2))
        self.hash_output = tb.Entry(right_panel, font=("Consolas", 10), bootstyle="success")
        self.hash_output.pack(fill=X, pady=2)
        
        # Action Buttons
        btn_frame = tb.Frame(right_panel)
        btn_frame.pack(fill=X, pady=15)
        tb.Button(btn_frame, text="Copy to Clipboard", bootstyle="secondary-outline", command=self.copy_hash).pack(side=LEFT, padx=5)
        tb.Button(btn_frame, text="Export Hash File", bootstyle="info-outline", command=self.export_hash_action).pack(side=LEFT, padx=5)
        tb.Button(btn_frame, text="Clear All", bootstyle="secondary-outline", command=self.clear_fields).pack(side=RIGHT, padx=5)

    def browse_file(self):
        path = filedialog.askopenfilename(title="Select File to Hash")
        if path:
            self.file_entry.delete(0, tk.END)
            self.file_entry.insert(0, path)

    def hash_text_action(self):
        text = self.text_input.get("1.0", tk.END).strip()
        algo = self.algo_var.get()
        
        if not text:
            messagebox.showerror("Hashing Failed", "Text field is empty.")
            return
            
        self.controller.set_status(f"Hashing text using {algo}...", is_busy=True)
        try:
            digest, stats = HashEngine.hash_text(text, algo)
            self.hash_output.delete(0, tk.END)
            self.hash_output.insert(0, digest)
            self.controller.set_status(f"Hashed text in {stats['time_ms']:.3f}ms.")
        except Exception as e:
            self.controller.set_status("Hashing failed")
            messagebox.showerror("Error", str(e))

    def hash_file_action(self):
        file_path = self.file_entry.get().strip()
        algo = self.algo_var.get()
        
        if not file_path:
            messagebox.showerror("Hashing Failed", "Please browse and select a file first.")
            return
            
        self.controller.set_status(f"Hashing file using {algo} (chunk-based)...", is_busy=True)
        try:
            digest, stats = HashEngine.hash_file(file_path, algo)
            self.hash_output.delete(0, tk.END)
            self.hash_output.insert(0, digest)
            
            # Format metrics
            size_mb = stats["input_bytes"] / (1024 * 1024)
            self.metrics_var.set(
                f"Performance: Hashed in {stats['time_ms']:.1f}ms\n"
                f"File Size: {stats['input_bytes']:,} bytes ({size_mb:.2f} MB)"
            )
            self.controller.set_status(f"File hashed successfully.")
        except Exception as e:
            self.controller.set_status("File hashing failed")
            messagebox.showerror("Error", str(e))

    def copy_hash(self):
        h = self.hash_output.get().strip()
        if not h:
            messagebox.showwarning("Warning", "Digest field is empty.")
            return
        self.clipboard_clear()
        self.clipboard_append(h)
        self.controller.set_status("Digest copied to clipboard.")

    def export_hash_action(self):
        digest = self.hash_output.get().strip()
        if not digest:
            messagebox.showerror("Export Failed", "No hash generated to export. Generate a hash first.")
            return
            
        save_path = filedialog.asksaveasfilename(
            title="Export Hash Value",
            defaultextension=".txt",
            filetypes=[("Text Files", "*.txt")]
        )
        if save_path:
            try:
                source = self.file_entry.get().strip()
                if not source:
                    source = "Plaintext user input"
                HashEngine.export_hash(digest, save_path, source)
                self.controller.set_status("Exported hash file.")
                messagebox.showinfo("Export Successful", f"Hash exported to:\n{save_path}")
            except Exception as e:
                messagebox.showerror("Export Failed", str(e))

    def clear_fields(self):
        self.text_input.delete("1.0", tk.END)
        self.file_entry.delete(0, tk.END)
        self.hash_output.delete(0, tk.END)
        self.metrics_var.set("Performance: -\nFile Size: -")

    def refresh(self):
        """Standard refresh hook."""
        pass
