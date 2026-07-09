import tkinter as tk
import ttkbootstrap as tb
from ttkbootstrap.constants import *
from tkinter import filedialog, messagebox

from cryptoshield.crypto.hybrid import HybridEngine
from cryptoshield.logger import log_event

class HybridPage(tb.Frame):
    """
    Hybrid Encryption Page view. Coordinates combined AES symmetric stream file encryption
    packaged inside an RSA public key asymmetric envelope.
    """
    def __init__(self, parent, controller):
        super().__init__(parent, padding=10)
        self.controller = controller
        
        self.setup_ui()
        
    def setup_ui(self):
        self.columnconfigure(0, weight=1)
        self.columnconfigure(1, weight=1)
        
        # --- LEFT PANEL: ENVELOPE ENCRYPTION ---
        left_panel = tb.LabelFrame(self, text="🔒 ENVELOPE ENCRYPTION (PACKAGER)", padding=12)
        left_panel.grid(row=0, column=0, sticky=NSEW, padx=(0, 10))
        
        # Public Key PEM
        tb.Label(left_panel, text="Step 1: Recipient RSA Public Key PEM:").pack(anchor=W, pady=2)
        self.pub_key_text = tk.Text(left_panel, height=4, font=("Consolas", 8), bg="#06090F", fg="#8B949E", insertbackground="white", relief=tk.FLAT)
        self.pub_key_text.pack(fill=X, pady=2)
        tb.Button(left_panel, text="Load Public Key PEM", bootstyle="info-outline-sm", command=self.load_pub_key).pack(anchor=W, pady=2)
        
        # File selector
        tb.Label(left_panel, text="Step 2: File to Encrypt:").pack(anchor=W, pady=(10, 2))
        enc_select = tb.Frame(left_panel)
        enc_select.pack(fill=X, pady=2)
        self.enc_src_entry = tb.Entry(enc_select, font=("Helvetica", 9))
        self.enc_src_entry.pack(side=LEFT, fill=X, expand=True, padx=(0, 5))
        tb.Button(enc_select, text="Browse", bootstyle="secondary", command=self.browse_enc_src).pack(side=RIGHT)
        
        # Output pack path
        tb.Label(left_panel, text="Step 3: Encrypted Pack Destination (.crypt):").pack(anchor=W, pady=(8, 2))
        enc_dst_select = tb.Frame(left_panel)
        enc_dst_select.pack(fill=X, pady=2)
        self.enc_dst_entry = tb.Entry(enc_dst_select, font=("Helvetica", 9))
        self.enc_dst_entry.pack(side=LEFT, fill=X, expand=True, padx=(0, 5))
        tb.Button(enc_dst_select, text="Browse", bootstyle="secondary", command=self.browse_enc_dst).pack(side=RIGHT)
        
        # Key Strength
        tb.Label(left_panel, text="Symmetric Key Strength:").pack(anchor=W, pady=(10, 2))
        self.aes_size_var = tk.IntVar(value=256)
        aes_opts = tb.Frame(left_panel)
        aes_opts.pack(fill=X, pady=2)
        tb.Radiobutton(aes_opts, text="AES-128", variable=self.aes_size_var, value=128).pack(side=LEFT, padx=10)
        tb.Radiobutton(aes_opts, text="AES-256 (Highly Secure)", variable=self.aes_size_var, value=256).pack(side=LEFT, padx=10)
        
        tb.Button(left_panel, text="🔒 Encrypt & Pack", bootstyle="success", command=self.encrypt_hybrid_action).pack(fill=X, pady=15)

        # --- RIGHT PANEL: DECRYPTION UNPACKER ---
        right_panel = tb.LabelFrame(self, text="🔓 DECRYPTION UNPACKER", padding=12)
        right_panel.grid(row=0, column=1, sticky=NSEW)
        
        # Private Key PEM
        tb.Label(right_panel, text="Step 1: Recipient RSA Private Key PEM:").pack(anchor=W, pady=2)
        self.priv_key_text = tk.Text(right_panel, height=4, font=("Consolas", 8), bg="#06090F", fg="#8B949E", insertbackground="white", relief=tk.FLAT)
        self.priv_key_text.pack(fill=X, pady=2)
        tb.Button(right_panel, text="Load Private Key PEM", bootstyle="info-outline-sm", command=self.load_priv_key).pack(anchor=W, pady=2)
        
        # File package selector
        tb.Label(right_panel, text="Step 2: Encrypted Package to Decrypt (.crypt):").pack(anchor=W, pady=(10, 2))
        dec_select = tb.Frame(right_panel)
        dec_select.pack(fill=X, pady=2)
        self.dec_src_entry = tb.Entry(dec_select, font=("Helvetica", 9))
        self.dec_src_entry.pack(side=LEFT, fill=X, expand=True, padx=(0, 5))
        tb.Button(dec_select, text="Browse", bootstyle="secondary", command=self.browse_dec_src).pack(side=RIGHT)
        
        # Restored file destination
        tb.Label(right_panel, text="Step 3: Restored File Destination:").pack(anchor=W, pady=(8, 2))
        dec_dst_select = tb.Frame(right_panel)
        dec_dst_select.pack(fill=X, pady=2)
        self.dec_dst_entry = tb.Entry(dec_dst_select, font=("Helvetica", 9))
        self.dec_dst_entry.pack(side=LEFT, fill=X, expand=True, padx=(0, 5))
        tb.Button(dec_dst_select, text="Browse", bootstyle="secondary", command=self.browse_dec_dst).pack(side=RIGHT)
        
        tb.Button(right_panel, text="🔓 Unpack & Decrypt", bootstyle="info", command=self.decrypt_hybrid_action).pack(fill=X, pady=15)
        
        # Stats Display Info
        self.stats_text_var = tk.StringVar(value="Operation stats will be shown here after execution.")
        tb.Label(right_panel, textvariable=self.stats_text_var, font=("Helvetica", 9), foreground="#8B949E", wraplength=400, justify=LEFT).pack(anchor=W)

    def load_pub_key(self):
        path = filedialog.askopenfilename(title="Load Public Key PEM", filetypes=[("PEM Files", "*.pem"), ("Key Files", "*.key")])
        if path:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    content = f.read().strip()
                from Crypto.PublicKey import RSA
                _ = RSA.import_key(content)
                self.pub_key_text.delete("1.0", tk.END)
                self.pub_key_text.insert(tk.END, content)
                self.controller.set_status("Public key loaded.")
            except Exception as e:
                messagebox.showerror("Key Error", f"Invalid public key:\n{str(e)}")

    def load_priv_key(self):
        path = filedialog.askopenfilename(title="Load Private Key PEM", filetypes=[("PEM Files", "*.pem"), ("Key Files", "*.key")])
        if path:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    content = f.read().strip()
                from Crypto.PublicKey import RSA
                k = RSA.import_key(content)
                if not k.has_private():
                    raise ValueError("This file is a public key, not a private key.")
                self.priv_key_text.delete("1.0", tk.END)
                self.priv_key_text.insert(tk.END, content)
                self.controller.set_status("Private key loaded.")
            except Exception as e:
                messagebox.showerror("Key Error", f"Invalid private key:\n{str(e)}")

    def browse_enc_src(self):
        path = filedialog.askopenfilename(title="Select File to Encrypt")
        if path:
            self.enc_src_entry.delete(0, tk.END)
            self.enc_src_entry.insert(0, path)

    def browse_enc_dst(self):
        path = filedialog.asksaveasfilename(title="Output Package Location", defaultextension=".crypt", filetypes=[("Encrypted Envelope", "*.crypt")])
        if path:
            self.enc_dst_entry.delete(0, tk.END)
            self.enc_dst_entry.insert(0, path)

    def browse_dec_src(self):
        path = filedialog.askopenfilename(title="Select Package File", filetypes=[("Encrypted Envelope", "*.crypt")])
        if path:
            self.dec_src_entry.delete(0, tk.END)
            self.dec_src_entry.insert(0, path)

    def browse_dec_dst(self):
        path = filedialog.asksaveasfilename(title="Select Output Save Path")
        if path:
            self.dec_dst_entry.delete(0, tk.END)
            self.dec_dst_entry.insert(0, path)

    def encrypt_hybrid_action(self):
        pub_pem = self.pub_key_text.get("1.0", tk.END).strip()
        src = self.enc_src_entry.get().strip()
        dst = self.enc_dst_entry.get().strip()
        aes_size = self.aes_size_var.get()
        
        if not pub_pem:
            messagebox.showerror("Failed", "Please load an RSA Public Key first.")
            return
        if not src or not dst:
            messagebox.showerror("Failed", "Provide both source and destination file paths.")
            return
            
        self.controller.set_status("Encrypting file with Hybrid encryption...", is_busy=True)
        try:
            stats = HybridEngine.encrypt_file(src, dst, pub_pem, aes_size)
            
            # Pre-fill decryption fields for user convenience
            self.dec_src_entry.delete(0, tk.END)
            self.dec_src_entry.insert(0, dst)
            
            self.stats_text_var.set(
                f"🛡️ Hybrid Encryption Envelope Saved!\n"
                f"Symmetric Key Size: AES-{stats['aes_key_size']}\n"
                f"Asymmetric Key Size: RSA-{stats['rsa_key_size']} bits\n"
                f"Encryption Duration: {stats['time_ms']:.1f} ms\n"
                f"Package File Size: {stats['output_size']:,} bytes"
            )
            self.controller.set_status("Hybrid packaging complete.")
            messagebox.showinfo("Success", f"Hybrid encrypted envelope created successfully!\nPath: {dst}")
        except Exception as e:
            self.controller.set_status("Hybrid encryption failed")
            messagebox.showerror("Encryption Error", str(e))

    def decrypt_hybrid_action(self):
        priv_pem = self.priv_key_text.get("1.0", tk.END).strip()
        src = self.dec_src_entry.get().strip()
        dst = self.dec_dst_entry.get().strip()
        
        if not priv_pem:
            messagebox.showerror("Failed", "Please load an RSA Private Key first.")
            return
        if not src or not dst:
            messagebox.showerror("Failed", "Provide both source envelope package and destination file paths.")
            return
            
        self.controller.set_status("Decrypting Hybrid package...", is_busy=True)
        try:
            stats = HybridEngine.decrypt_file(src, dst, priv_pem)
            self.stats_text_var.set(
                f"🔓 Hybrid Envelope Decrypted Successfully!\n"
                f"Symmetric Key size: AES-{stats['aes_key_size']}\n"
                f"Asymmetric Key size: RSA-{stats['rsa_key_size']} bits\n"
                f"Decryption Duration: {stats['time_ms']:.1f} ms\n"
                f"Restored File Size: {stats['output_size']:,} bytes"
            )
            self.controller.set_status("Hybrid extraction complete.")
            messagebox.showinfo("Success", f"File decrypted successfully!\nRestored: {dst}")
        except Exception as e:
            self.controller.set_status("Hybrid decryption failed")
            messagebox.showerror("Decryption Error", str(e))

    def refresh(self):
        """Standard refresh hook."""
        pass
