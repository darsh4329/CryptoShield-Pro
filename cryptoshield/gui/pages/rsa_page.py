import tkinter as tk
import ttkbootstrap as tb
from ttkbootstrap.constants import *
from tkinter import filedialog, messagebox

from cryptoshield.crypto.rsa import RSAEngine
from cryptoshield.logger import log_event

class RSAPage(tb.Frame):
    """
    RSA Module UI page. Allows generation of 2048-4096 bit key pairs,
    displaying PEM fingerprints, saving keys to disk, and message encryption/decryption.
    """
    def __init__(self, parent, controller):
        super().__init__(parent, padding=10)
        self.controller = controller
        
        self.setup_ui()
        
    def setup_ui(self):
        # Configure layout (2 columns)
        self.columnconfigure(0, weight=1)
        self.columnconfigure(1, weight=1)
        
        # --- LEFT PANEL: KEY GENERATOR & DATA ---
        left_panel = tb.Frame(self, padding=5)
        left_panel.grid(row=0, column=0, sticky=NSEW, padx=(0, 10))
        
        # 1. Generator Frame
        gen_frame = tb.LabelFrame(left_panel, text="🔑 RSA KEYPAIR GENERATION", padding=12)
        gen_frame.pack(fill=X, side=TOP, pady=(0, 15))
        
        tb.Label(gen_frame, text="Key Bit Size:").grid(row=0, column=0, sticky=W, pady=5)
        self.key_size_var = tk.IntVar(value=2048)
        
        sizes_frame = tb.Frame(gen_frame)
        sizes_frame.grid(row=0, column=1, sticky=W, pady=5)
        for val in (2048, 3072, 4096):
            tb.Radiobutton(sizes_frame, text=f"{val} bit", variable=self.key_size_var, value=val).pack(side=LEFT, padx=10)
            
        tb.Button(gen_frame, text="Generate Key Pair", bootstyle="primary", command=self.generate_keys_action).grid(row=1, column=0, columnspan=2, sticky=EW, pady=10)
        
        # 2. Key Details Frame
        details_frame = tb.LabelFrame(left_panel, text="ℹ️ KEY METADATA / FINGERPRINTS", padding=12)
        details_frame.pack(fill=BOTH, expand=True, side=TOP)
        
        self.fingerprint_sha256_var = tk.StringVar(value="-")
        self.fingerprint_md5_var = tk.StringVar(value="-")
        self.key_info_var = tk.StringVar(value="No key loaded.")
        
        tb.Label(details_frame, text="Key Info:").grid(row=0, column=0, sticky=NW, pady=3)
        self.info_lbl = tb.Label(details_frame, textvariable=self.key_info_var, font=("Helvetica", 9, "bold"))
        self.info_lbl.grid(row=0, column=1, sticky=W, pady=3, padx=10)
        
        tb.Label(details_frame, text="SHA-256 Fingerprint:").grid(row=1, column=0, sticky=NW, pady=3)
        self.fp_sha_lbl = tb.Label(details_frame, textvariable=self.fingerprint_sha256_var, font=("Consolas", 8), wraplength=250, justify=LEFT)
        self.fp_sha_lbl.grid(row=1, column=1, sticky=W, pady=3, padx=10)
        
        tb.Label(details_frame, text="MD5 Fingerprint:").grid(row=2, column=0, sticky=NW, pady=3)
        self.fp_md5_lbl = tb.Label(details_frame, textvariable=self.fingerprint_md5_var, font=("Consolas", 8), wraplength=250, justify=LEFT)
        self.fp_md5_lbl.grid(row=2, column=1, sticky=W, pady=3, padx=10)
        
        details_frame.columnconfigure(1, weight=1)
        
        # Save / Load buttons
        save_load_frame = tb.Frame(details_frame)
        save_load_frame.grid(row=3, column=0, columnspan=2, sticky=EW, pady=15)
        tb.Button(save_load_frame, text="Save Private Key", bootstyle="secondary-outline", command=self.save_private_key_dialog).pack(side=LEFT, padx=5)
        tb.Button(save_load_frame, text="Save Public Key", bootstyle="secondary-outline", command=self.save_public_key_dialog).pack(side=LEFT, padx=5)
        tb.Button(save_load_frame, text="Load Public Key", bootstyle="info-outline", command=self.load_public_key_dialog).pack(side=LEFT, padx=5)
        tb.Button(save_load_frame, text="Load Private Key", bootstyle="info-outline", command=self.load_private_key_dialog).pack(side=LEFT, padx=5)

        # --- RIGHT PANEL: MESSAGE OPERATIONS ---
        right_panel = tb.LabelFrame(self, text="📝 ASYMMETRIC ENVELOPE (RSA-OAEP)", padding=12)
        right_panel.grid(row=0, column=1, sticky=NSEW)
        
        # Public Key text area for loading/verifying
        tb.Label(right_panel, text="Loaded Public Key (for Encryption):").pack(anchor=W, pady=2)
        self.pub_key_text = tk.Text(right_panel, height=4, font=("Consolas", 8), bg="#06090F", fg="#8B949E", insertbackground="white", relief=tk.FLAT)
        self.pub_key_text.pack(fill=X, pady=2)
        
        # Private Key text area
        tb.Label(right_panel, text="Loaded Private Key (for Decryption):").pack(anchor=W, pady=2)
        self.priv_key_text = tk.Text(right_panel, height=4, font=("Consolas", 8), bg="#06090F", fg="#8B949E", insertbackground="white", relief=tk.FLAT)
        self.priv_key_text.pack(fill=X, pady=2)
        
        # Plaintext field
        tb.Label(right_panel, text="Plaintext Message:").pack(anchor=W, pady=(8, 2))
        self.msg_input = tk.Text(right_panel, height=5, font=("Helvetica", 10), bg="#06090F", fg="#FFFFFF", insertbackground="white", relief=tk.FLAT)
        self.msg_input.pack(fill=BOTH, expand=True, pady=2)
        
        # Ciphertext output field
        tb.Label(right_panel, text="Encrypted Ciphertext (Base64):").pack(anchor=W, pady=(8, 2))
        self.cipher_output = tk.Text(right_panel, height=5, font=("Consolas", 9), bg="#06090F", fg="#00FFCD", insertbackground="white", relief=tk.FLAT)
        self.cipher_output.pack(fill=BOTH, expand=True, pady=2)
        
        btn_action_frame = tb.Frame(right_panel)
        btn_action_frame.pack(fill=X, pady=10)
        tb.Button(btn_action_frame, text="🔒 Encrypt Message", bootstyle="success", command=self.encrypt_action).pack(side=LEFT, padx=5)
        tb.Button(btn_action_frame, text="🔓 Decrypt Message", bootstyle="info", command=self.decrypt_action).pack(side=LEFT, padx=5)
        tb.Button(btn_action_frame, text="Clear All", bootstyle="secondary-outline", command=self.clear_fields).pack(side=RIGHT, padx=5)

    def generate_keys_action(self):
        bits = self.key_size_var.get()
        self.controller.set_status("Generating key pair (this may take a moment)...", is_busy=True)
        try:
            priv, pub, stats = RSAEngine.generate_key_pair(bits)
            
            # Update key texts
            self.priv_key_text.delete("1.0", tk.END)
            self.priv_key_text.insert(tk.END, priv)
            self.pub_key_text.delete("1.0", tk.END)
            self.pub_key_text.insert(tk.END, pub)
            
            # Show fingerprints
            self.update_key_info(pub)
            
            self.controller.set_status(f"Generated RSA-{bits} key pair in {stats['generation_time_ms']:.1f}ms.")
            messagebox.showinfo("Success", f"RSA {bits}-bit key pair generated successfully!")
        except Exception as e:
            self.controller.set_status("Key generation failed")
            messagebox.showerror("Error", str(e))

    def update_key_info(self, pub_pem: str):
        try:
            details = RSAEngine.get_key_details(pub_pem)
            self.key_info_var.set(f"RSA Public Key | Size: {details['bit_size']} bits")
            self.fingerprint_sha256_var.set(details["fingerprint_sha256"])
            self.fingerprint_md5_var.set(details["fingerprint_md5"])
        except Exception:
            self.key_info_var.set("Invalid key details.")
            self.fingerprint_sha256_var.set("-")
            self.fingerprint_md5_var.set("-")

    def save_private_key_dialog(self):
        priv_pem = self.priv_key_text.get("1.0", tk.END).strip()
        if not priv_pem:
            messagebox.showerror("Save Failed", "Private key field is empty. Generate a key pair first.")
            return
            
        save_path = filedialog.asksaveasfilename(
            title="Save Private Key File",
            defaultextension=".pem",
            filetypes=[("PEM Files", "*.pem"), ("Key Files", "*.key")]
        )
        if save_path:
            try:
                with open(save_path, "w", encoding="utf-8") as f:
                    f.write(priv_pem)
                self.controller.set_status("Private key saved.")
                messagebox.showinfo("Success", f"Private key saved to:\n{save_path}")
            except Exception as e:
                messagebox.showerror("Save Failed", str(e))

    def save_public_key_dialog(self):
        pub_pem = self.pub_key_text.get("1.0", tk.END).strip()
        if not pub_pem:
            messagebox.showerror("Save Failed", "Public key field is empty. Generate a key pair first.")
            return
            
        save_path = filedialog.asksaveasfilename(
            title="Save Public Key File",
            defaultextension=".pem",
            filetypes=[("PEM Files", "*.pem"), ("Key Files", "*.key")]
        )
        if save_path:
            try:
                with open(save_path, "w", encoding="utf-8") as f:
                    f.write(pub_pem)
                self.controller.set_status("Public key saved.")
                messagebox.showinfo("Success", f"Public key saved to:\n{save_path}")
            except Exception as e:
                messagebox.showerror("Save Failed", str(e))

    def load_public_key_dialog(self):
        load_path = filedialog.askopenfilename(
            title="Load Public Key PEM",
            filetypes=[("PEM Files", "*.pem"), ("Key Files", "*.key"), ("All Files", "*.*")]
        )
        if load_path:
            try:
                with open(load_path, "r", encoding="utf-8") as f:
                    pem_data = f.read().strip()
                # Validate
                _ = RSAEngine.get_key_details(pem_data)
                self.pub_key_text.delete("1.0", tk.END)
                self.pub_key_text.insert(tk.END, pem_data)
                self.update_key_info(pem_data)
                self.controller.set_status("Public key loaded.")
            except Exception as e:
                messagebox.showerror("Load Failed", f"Invalid RSA Public Key file:\n{str(e)}")

    def load_private_key_dialog(self):
        load_path = filedialog.askopenfilename(
            title="Load Private Key PEM",
            filetypes=[("PEM Files", "*.pem"), ("Key Files", "*.key"), ("All Files", "*.*")]
        )
        if load_path:
            try:
                with open(load_path, "r", encoding="utf-8") as f:
                    pem_data = f.read().strip()
                # Validate
                details = RSAEngine.get_key_details(pem_data)
                if details["type"] != "Private":
                    raise ValueError("Loaded key is a public key, private key required.")
                self.priv_key_text.delete("1.0", tk.END)
                self.priv_key_text.insert(tk.END, pem_data)
                
                # Deriving public key from private key to display fingerprints
                from Crypto.PublicKey import RSA
                key = RSA.import_key(pem_data)
                pub_pem = key.publickey().export_key().decode("utf-8")
                self.pub_key_text.delete("1.0", tk.END)
                self.pub_key_text.insert(tk.END, pub_pem)
                self.update_key_info(pub_pem)
                
                self.controller.set_status("Private key loaded.")
            except Exception as e:
                messagebox.showerror("Load Failed", f"Invalid RSA Private Key file:\n{str(e)}")

    def encrypt_action(self):
        pub_pem = self.pub_key_text.get("1.0", tk.END).strip()
        msg = self.msg_input.get("1.0", tk.END).strip()
        
        if not pub_pem:
            messagebox.showerror("Encryption Failed", "Please generate or load an RSA public key first.")
            return
        if not msg:
            messagebox.showerror("Encryption Failed", "Plaintext message is empty.")
            return
            
        self.controller.set_status("Encrypting message...", is_busy=True)
        try:
            ciphertext, stats = RSAEngine.encrypt_message_b64(msg, pub_pem)
            self.cipher_output.delete("1.0", tk.END)
            self.cipher_output.insert(tk.END, ciphertext)
            self.controller.set_status(f"Encrypted in {stats['time_ms']:.2f}ms.")
        except Exception as e:
            self.controller.set_status("Encryption failed")
            messagebox.showerror("Encryption Error", str(e))

    def decrypt_action(self):
        priv_pem = self.priv_key_text.get("1.0", tk.END).strip()
        ciphertext = self.cipher_output.get("1.0", tk.END).strip()
        
        if not priv_pem:
            messagebox.showerror("Decryption Failed", "Please generate or load an RSA private key first.")
            return
        if not ciphertext:
            messagebox.showerror("Decryption Failed", "Ciphertext payload is empty.")
            return
            
        self.controller.set_status("Decrypting message...", is_busy=True)
        try:
            plaintext, stats = RSAEngine.decrypt_message_b64(ciphertext, priv_pem)
            self.msg_input.delete("1.0", tk.END)
            self.msg_input.insert(tk.END, plaintext)
            self.controller.set_status(f"Decrypted in {stats['time_ms']:.2f}ms.")
        except Exception as e:
            self.controller.set_status("Decryption failed")
            messagebox.showerror("Decryption Error", str(e))

    def clear_fields(self):
        self.pub_key_text.delete("1.0", tk.END)
        self.priv_key_text.delete("1.0", tk.END)
        self.msg_input.delete("1.0", tk.END)
        self.cipher_output.delete("1.0", tk.END)
        self.key_info_var.set("No key loaded.")
        self.fingerprint_sha256_var.set("-")
        self.fingerprint_md5_var.set("-")

    def refresh(self):
        """Standard refresh hook."""
        pass
