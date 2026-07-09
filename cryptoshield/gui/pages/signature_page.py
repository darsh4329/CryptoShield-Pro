import tkinter as tk
import ttkbootstrap as tb
from ttkbootstrap.constants import *
from tkinter import filedialog, messagebox

from cryptoshield.crypto.signatures import SignatureEngine
from cryptoshield.logger import log_event

class SignaturePage(tb.Frame):
    """
    Digital Signatures page view. Supports RSA PSS signing and verification
    for both text inputs and local files, with color-coded verification banners.
    """
    def __init__(self, parent, controller):
        super().__init__(parent, padding=10)
        self.controller = controller
        
        self.setup_ui()
        
    def setup_ui(self):
        self.columnconfigure(0, weight=1)
        self.columnconfigure(1, weight=1)
        
        # --- LEFT PANEL: CREATE SIGNATURE ---
        left_panel = tb.LabelFrame(self, text="✒️ CREATE DIGITAL SIGNATURE", padding=12)
        left_panel.grid(row=0, column=0, sticky=NSEW, padx=(0, 10))
        
        # Load Private Key Block
        tb.Label(left_panel, text="Step 1: Load RSA Private Key PEM:").pack(anchor=W, pady=2)
        self.priv_key_text = tk.Text(left_panel, height=4, font=("Consolas", 8), bg="#06090F", fg="#8B949E", insertbackground="white", relief=tk.FLAT)
        self.priv_key_text.pack(fill=X, pady=2)
        
        btn_priv_frame = tb.Frame(left_panel)
        btn_priv_frame.pack(fill=X, pady=2)
        tb.Button(btn_priv_frame, text="Load Private Key PEM", bootstyle="info-outline-sm", command=self.load_priv_key).pack(side=LEFT)
        
        # Sign Target (Text or File toggle)
        tb.Label(left_panel, text="Step 2: Signature Payload Type:").pack(anchor=W, pady=(10, 2))
        self.sign_type_var = tk.StringVar(value="text")
        
        type_frame = tb.Frame(left_panel)
        type_frame.pack(fill=X, pady=2)
        tb.Radiobutton(type_frame, text="Text Payload", variable=self.sign_type_var, value="text", command=self.toggle_payload_type).pack(side=LEFT, padx=10)
        tb.Radiobutton(type_frame, text="File Payload", variable=self.sign_type_var, value="file", command=self.toggle_payload_type).pack(side=LEFT, padx=10)
        
        # Text input block
        self.text_container = tb.Frame(left_panel)
        self.text_container.pack(fill=BOTH, expand=True, pady=5)
        tb.Label(self.text_container, text="Text to Sign:").pack(anchor=W, pady=2)
        self.text_to_sign = tk.Text(self.text_container, height=4, font=("Helvetica", 10), bg="#06090F", fg="#FFFFFF", insertbackground="white", relief=tk.FLAT)
        self.text_to_sign.pack(fill=X)
        
        # File input block (initially hidden)
        self.file_container = tb.Frame(left_panel)
        tb.Label(self.file_container, text="File to Sign:").pack(anchor=W, pady=2)
        file_select = tb.Frame(self.file_container)
        file_select.pack(fill=X)
        self.file_to_sign_entry = tb.Entry(file_select, font=("Helvetica", 9))
        self.file_to_sign_entry.pack(side=LEFT, fill=X, expand=True, padx=(0, 5))
        tb.Button(file_select, text="Browse", bootstyle="secondary-sm", command=self.browse_sign_file).pack(side=RIGHT)
        
        # Action Trigger
        tb.Button(left_panel, text="✒️ Generate Signature", bootstyle="primary", command=self.generate_signature_action).pack(fill=X, pady=10)
        
        # Output base64 Signature
        tb.Label(left_panel, text="Generated Signature (Base64 Enveloped):").pack(anchor=W, pady=2)
        self.sig_output = tk.Text(left_panel, height=4, font=("Consolas", 8), bg="#06090F", fg="#00FFCD", insertbackground="white", relief=tk.FLAT)
        self.sig_output.pack(fill=X, pady=2)
        
        # Copy / Export
        sig_ctrl = tb.Frame(left_panel)
        sig_ctrl.pack(fill=X, pady=5)
        tb.Button(sig_ctrl, text="Copy Signature", bootstyle="secondary-outline-sm", command=self.copy_sig).pack(side=LEFT, padx=3)
        tb.Button(sig_ctrl, text="Export Signature File", bootstyle="info-outline-sm", command=self.export_sig).pack(side=LEFT, padx=3)

        # --- RIGHT PANEL: VERIFY SIGNATURE ---
        right_panel = tb.LabelFrame(self, text="🛡️ VERIFY DIGITAL SIGNATURE", padding=12)
        right_panel.grid(row=0, column=1, sticky=NSEW)
        
        # Load Public Key PEM
        tb.Label(right_panel, text="Step 1: Load RSA Public Key PEM:").pack(anchor=W, pady=2)
        self.pub_key_text = tk.Text(right_panel, height=4, font=("Consolas", 8), bg="#06090F", fg="#8B949E", insertbackground="white", relief=tk.FLAT)
        self.pub_key_text.pack(fill=X, pady=2)
        
        btn_pub_frame = tb.Frame(right_panel)
        btn_pub_frame.pack(fill=X, pady=2)
        tb.Button(btn_pub_frame, text="Load Public Key PEM", bootstyle="info-outline-sm", command=self.load_pub_key).pack(side=LEFT)
        
        # Input base64 Signature
        tb.Label(right_panel, text="Step 2: Enter Signature (Base64):").pack(anchor=W, pady=(10, 2))
        self.sig_verify_input = tk.Text(right_panel, height=3, font=("Consolas", 8), bg="#06090F", fg="#FFFFFF", insertbackground="white", relief=tk.FLAT)
        self.sig_verify_input.pack(fill=X, pady=2)
        
        # Action Trigger
        tb.Button(right_panel, text="🛡️ Verify Signature", bootstyle="primary", command=self.verify_signature_action).pack(fill=X, pady=10)
        
        # Visual Verification status box
        self.status_container = tb.Frame(right_panel, padding=15, bootstyle="secondary")
        self.status_container.pack(fill=X, pady=10)
        
        self.status_lbl = tb.Label(
            self.status_container,
            text="VERIFICATION STATUS: IDLE",
            font=("Helvetica", 11, "bold"),
            bootstyle="inverse-secondary",
            anchor=CENTER
        )
        self.status_lbl.pack(fill=X)

    def toggle_payload_type(self):
        t = self.sign_type_var.get()
        if t == "text":
            self.file_container.pack_forget()
            self.text_container.pack(fill=BOTH, expand=True, pady=5)
        else:
            self.text_container.pack_forget()
            self.file_container.pack(fill=X, pady=5)

    def load_priv_key(self):
        path = filedialog.askopenfilename(title="Load Private Key File", filetypes=[("PEM Files", "*.pem"), ("Key Files", "*.key")])
        if path:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    content = f.read().strip()
                # quick load check
                from Crypto.PublicKey import RSA
                k = RSA.import_key(content)
                if not k.has_private():
                    raise ValueError("Key has no private exponent. Public key loaded by mistake.")
                self.priv_key_text.delete("1.0", tk.END)
                self.priv_key_text.insert(tk.END, content)
                self.controller.set_status("Private key loaded for signing.")
            except Exception as e:
                messagebox.showerror("Key Error", f"Failed to load private key:\n{str(e)}")

    def load_pub_key(self):
        path = filedialog.askopenfilename(title="Load Public Key File", filetypes=[("PEM Files", "*.pem"), ("Key Files", "*.key")])
        if path:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    content = f.read().strip()
                from Crypto.PublicKey import RSA
                _ = RSA.import_key(content)
                self.pub_key_text.delete("1.0", tk.END)
                self.pub_key_text.insert(tk.END, content)
                self.controller.set_status("Public key loaded for verification.")
            except Exception as e:
                messagebox.showerror("Key Error", f"Failed to load public key:\n{str(e)}")

    def browse_sign_file(self):
        path = filedialog.askopenfilename(title="Select File to Sign/Verify")
        if path:
            self.file_to_sign_entry.delete(0, tk.END)
            self.file_to_sign_entry.insert(0, path)

    def generate_signature_action(self):
        priv_pem = self.priv_key_text.get("1.0", tk.END).strip()
        payload_type = self.sign_type_var.get()
        
        if not priv_pem:
            messagebox.showerror("Signature Failed", "Load an RSA private key first.")
            return
            
        self.controller.set_status("Generating RSA-PSS signature...", is_busy=True)
        try:
            if payload_type == "text":
                text = self.text_to_sign.get("1.0", tk.END).strip()
                if not text:
                    raise ValueError("Text payload is empty.")
                sig, stats = SignatureEngine.sign_text(text, priv_pem)
            else:
                file_path = self.file_to_sign_entry.get().strip()
                if not file_path:
                    raise ValueError("Browse and select a file payload first.")
                sig, stats = SignatureEngine.sign_file(file_path, priv_pem)
                
            self.sig_output.delete("1.0", tk.END)
            self.sig_output.insert(tk.END, sig)
            self.sig_verify_input.delete("1.0", tk.END)
            self.sig_verify_input.insert(tk.END, sig) # Pre-fill verification field for easy testing
            
            self.controller.set_status(f"Signature generated in {stats['time_ms']:.2f}ms.")
        except Exception as e:
            self.controller.set_status("Signature generation failed")
            messagebox.showerror("Signature Error", str(e))

    def verify_signature_action(self):
        pub_pem = self.pub_key_text.get("1.0", tk.END).strip()
        sig_b64 = self.sig_verify_input.get("1.0", tk.END).strip()
        payload_type = self.sign_type_var.get()
        
        if not pub_pem:
            messagebox.showerror("Verification Failed", "Load an RSA public key first.")
            return
        if not sig_b64:
            messagebox.showerror("Verification Failed", "Signature field is empty.")
            return
            
        self.controller.set_status("Verifying RSA-PSS signature...", is_busy=True)
        try:
            if payload_type == "text":
                text = self.text_to_sign.get("1.0", tk.END).strip()
                if not text:
                    raise ValueError("Text payload is empty. Use text box on left to specify verification payload.")
                verified, stats = SignatureEngine.verify_text(text, sig_b64, pub_pem)
            else:
                file_path = self.file_to_sign_entry.get().strip()
                if not file_path:
                    raise ValueError("Select file payload first on the left side.")
                verified, stats = SignatureEngine.verify_file(file_path, sig_b64, pub_pem)
                
            # Update verification banner dynamically
            if verified:
                self.status_container.config(bootstyle="success")
                self.status_lbl.config(
                    text="✓ SIGNATURE VERIFIED: INTEGRITY OK",
                    bootstyle="inverse-success"
                )
                self.controller.set_status("Verification complete: MATCH.")
            else:
                self.status_container.config(bootstyle="danger")
                self.status_lbl.config(
                    text="❌ VERIFICATION FAILED: TAMPERED PAYLOAD OR INVALID KEY",
                    bootstyle="inverse-danger"
                )
                self.controller.set_status("Verification complete: FAIL.")
        except Exception as e:
            self.controller.set_status("Verification failed")
            self.status_container.config(bootstyle="danger")
            self.status_lbl.config(text="ERROR DURING VERIFICATION", bootstyle="inverse-danger")
            messagebox.showerror("Verification Error", str(e))

    def copy_sig(self):
        sig = self.sig_output.get("1.0", tk.END).strip()
        if not sig:
            return
        self.clipboard_clear()
        self.clipboard_append(sig)
        self.controller.set_status("Signature copied to clipboard.")

    def export_sig(self):
        sig = self.sig_output.get("1.0", tk.END).strip()
        if not sig:
            return
        path = filedialog.asksaveasfilename(title="Save Signature File", defaultextension=".sig", filetypes=[("Signature Files", "*.sig")])
        if path:
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(sig)
                self.controller.set_status("Signature exported.")
            except Exception as e:
                messagebox.showerror("Error", str(e))

    def refresh(self):
        """Standard refresh hook."""
        pass
