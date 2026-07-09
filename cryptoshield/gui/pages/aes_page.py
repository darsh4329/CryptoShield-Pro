import tkinter as tk
import ttkbootstrap as tb
from ttkbootstrap.constants import *
from tkinter import filedialog, messagebox
import base64

from cryptoshield.crypto.aes import AESEngine
from cryptoshield.logger import log_event
from cryptoshield.utils.password_analyzer import PasswordAnalyzer

class AESPage(tb.Frame):
    """
    AES Module UI view. Supports interactive text encryption, file encryption,
    AES-128/192/256-bit settings, and key storage exporting.
    """
    def __init__(self, parent, controller):
        super().__init__(parent, padding=10)
        self.controller = controller
        
        self.current_key: bytes = b""
        
        self.setup_ui()
        
    def setup_ui(self):
        # Configure layout (2 equal columns)
        self.columnconfigure(0, weight=1)
        self.columnconfigure(1, weight=1)
        
        # --- LEFT SIDE: KEY MANAGEMENT & FILE CRYPTO ---
        left_panel = tb.Frame(self, padding=5)
        left_panel.grid(row=0, column=0, sticky=NSEW, padx=(0, 10))
        
        # 1. Key Configuration Frame
        key_frame = tb.LabelFrame(left_panel, text="🔑 KEY CONFIGURATION (AES-GCM)", padding=12)
        key_frame.pack(fill=X, side=TOP, pady=(0, 15))
        
        tb.Label(key_frame, text="Key Strength:").grid(row=0, column=0, sticky=W, pady=5)
        self.key_size_var = tk.IntVar(value=256)
        
        sizes_frame = tb.Frame(key_frame)
        sizes_frame.grid(row=0, column=1, sticky=W, pady=5)
        for val in (128, 192, 256):
            tb.Radiobutton(sizes_frame, text=f"AES-{val}", variable=self.key_size_var, value=val).pack(side=LEFT, padx=10)
            
        # Key Entry Field
        tb.Label(key_frame, text="Active Key (Base64):").grid(row=1, column=0, sticky=W, pady=5)
        self.key_entry = tb.Entry(key_frame, font=("Consolas", 9))
        self.key_entry.grid(row=1, column=1, columnspan=2, sticky=EW, pady=5)
        key_frame.columnconfigure(1, weight=1)
        
        # Button actions
        btn_frame = tb.Frame(key_frame)
        btn_frame.grid(row=2, column=0, columnspan=3, sticky=EW, pady=10)
        
        tb.Button(btn_frame, text="Generate Secure Key", bootstyle="primary", command=self.generate_new_key).pack(side=LEFT, padx=5)
        tb.Button(btn_frame, text="Export Key", bootstyle="secondary-outline", command=self.export_key_dialog).pack(side=LEFT, padx=5)
        tb.Button(btn_frame, text="Load Key File", bootstyle="info-outline", command=self.import_key_dialog).pack(side=LEFT, padx=5)
        
        # 2. File Encryption Frame
        file_frame = tb.LabelFrame(left_panel, text="📁 FILE ENCRYPTION / DECRYPTION", padding=12)
        file_frame.pack(fill=BOTH, expand=True, side=TOP)
        
        tb.Label(file_frame, text="Source File:").pack(anchor=W, pady=2)
        
        src_select_frame = tb.Frame(file_frame)
        src_select_frame.pack(fill=X, pady=2)
        self.src_file_entry = tb.Entry(src_select_frame, font=("Helvetica", 9))
        self.src_file_entry.pack(side=LEFT, fill=X, expand=True, padx=(0, 5))
        tb.Button(src_select_frame, text="Browse", bootstyle="secondary", command=self.browse_src_file).pack(side=RIGHT)
        
        tb.Label(file_frame, text="Output Path:").pack(anchor=W, pady=(8, 2))
        
        dst_select_frame = tb.Frame(file_frame)
        dst_select_frame.pack(fill=X, pady=2)
        self.dst_file_entry = tb.Entry(dst_select_frame, font=("Helvetica", 9))
        self.dst_file_entry.pack(side=LEFT, fill=X, expand=True, padx=(0, 5))
        tb.Button(dst_select_frame, text="Browse", bootstyle="secondary", command=self.browse_dst_file).pack(side=RIGHT)
        
        # Action Buttons
        file_btn_frame = tb.Frame(file_frame)
        file_btn_frame.pack(fill=X, pady=15)
        tb.Button(file_btn_frame, text="🔒 Encrypt File", bootstyle="success", command=self.encrypt_file_action, width=15).pack(side=LEFT, padx=5)
        tb.Button(file_btn_frame, text="🔓 Decrypt File", bootstyle="info", command=self.decrypt_file_action, width=15).pack(side=LEFT, padx=5)
        
        # --- RIGHT SIDE: TEXT CRYPTO ---
        right_panel = tb.LabelFrame(self, text="📝 TEXT ENCRYPTION / DECRYPTION", padding=12)
        right_panel.grid(row=0, column=1, sticky=NSEW)
        
        tb.Label(right_panel, text="Plaintext / Output Input:").pack(anchor=W, pady=2)
        self.text_input = tk.Text(right_panel, height=8, font=("Helvetica", 10), bg="#06090F", fg="#FFFFFF", insertbackground="white", relief=tk.FLAT)
        self.text_input.pack(fill=BOTH, expand=True, pady=2)
        
        tb.Label(right_panel, text="Ciphertext Payload (Base64 Envelope):").pack(anchor=W, pady=(8, 2))
        self.text_output = tk.Text(right_panel, height=8, font=("Consolas", 9), bg="#06090F", fg="#00FFCD", insertbackground="white", relief=tk.FLAT)
        self.text_output.pack(fill=BOTH, expand=True, pady=2)
        
        text_btn_frame = tb.Frame(right_panel)
        text_btn_frame.pack(fill=X, pady=10)
        tb.Button(text_btn_frame, text="🔒 Encrypt Text", bootstyle="success", command=self.encrypt_text_action).pack(side=LEFT, padx=5)
        tb.Button(text_btn_frame, text="🔓 Decrypt Text", bootstyle="info", command=self.decrypt_text_action).pack(side=LEFT, padx=5)
        tb.Button(text_btn_frame, text="Clear Fields", bootstyle="secondary-outline", command=self.clear_text_fields).pack(side=RIGHT, padx=5)

    def get_validated_key(self) -> bytes:
        """Retrieves and checks the active key, raising error if invalid."""
        key_str = self.key_entry.get().strip()
        if not key_str:
            raise ValueError("No AES key loaded. Please click 'Generate Secure Key' or enter a valid Base64 key.")
        return AESEngine.import_key(key_str)

    def generate_new_key(self):
        try:
            bits = self.key_size_var.get()
            key = AESEngine.generate_key(bits)
            key_b64 = AESEngine.export_key(key)
            self.key_entry.delete(0, tk.END)
            self.key_entry.insert(0, key_b64)
            self.controller.set_status(f"Generated new secure AES-{bits} key.")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def export_key_dialog(self):
        try:
            key_str = self.key_entry.get().strip()
            if not key_str:
                raise ValueError("Key entry is empty. Generate a key first.")
            # Verify validity
            _ = self.get_validated_key()
            
            save_path = filedialog.asksaveasfilename(
                title="Export AES Key",
                defaultextension=".key",
                filetypes=[("AES Key Files", "*.key"), ("Text Files", "*.txt")]
            )
            if save_path:
                with open(save_path, "w", encoding="utf-8") as f:
                    f.write(key_str)
                self.controller.set_status("AES key exported successfully.")
                messagebox.showinfo("Export Successful", f"Key saved to:\n{save_path}")
        except Exception as e:
            messagebox.showerror("Export Failed", str(e))

    def import_key_dialog(self):
        load_path = filedialog.askopenfilename(
            title="Import AES Key",
            filetypes=[("AES Key Files", "*.key"), ("Text Files", "*.txt"), ("All Files", "*.*")]
        )
        if load_path:
            try:
                with open(load_path, "r", encoding="utf-8") as f:
                    key_str = f.read().strip()
                # Validate key structure
                _ = AESEngine.import_key(key_str)
                self.key_entry.delete(0, tk.END)
                self.key_entry.insert(0, key_str)
                self.controller.set_status("Imported AES key successfully.")
            except Exception as e:
                messagebox.showerror("Import Failed", f"Invalid key file content:\n{str(e)}")

    def browse_src_file(self):
        path = filedialog.askopenfilename(title="Select File to Process")
        if path:
            self.src_file_entry.delete(0, tk.END)
            self.src_file_entry.insert(0, path)

    def browse_dst_file(self):
        path = filedialog.asksaveasfilename(title="Select Destination Location")
        if path:
            self.dst_file_entry.delete(0, tk.END)
            self.dst_file_entry.insert(0, path)

    def encrypt_text_action(self):
        try:
            key = self.get_validated_key()
            plaintext = self.text_input.get("1.0", tk.END).strip()
            if not plaintext:
                raise ValueError("Plaintext input is empty.")
                
            self.controller.set_status("Encrypting text...", is_busy=True)
            ciphertext, stats = AESEngine.encrypt_text(plaintext, key)
            
            self.text_output.delete("1.0", tk.END)
            self.text_output.insert(tk.END, ciphertext)
            
            msg = f"Encrypted in {stats['time_ms']:.3f}ms | Overheads: {stats['overhead_bytes']} bytes."
            self.controller.set_status(msg)
        except Exception as e:
            self.controller.set_status("Encryption failed")
            messagebox.showerror("Encryption Error", str(e))

    def decrypt_text_action(self):
        try:
            key = self.get_validated_key()
            ciphertext = self.text_output.get("1.0", tk.END).strip()
            if not ciphertext:
                raise ValueError("Ciphertext input is empty.")
                
            self.controller.set_status("Decrypting text...", is_busy=True)
            plaintext, stats = AESEngine.decrypt_text(ciphertext, key)
            
            self.text_input.delete("1.0", tk.END)
            self.text_input.insert(tk.END, plaintext)
            
            msg = f"Decrypted in {stats['time_ms']:.3f}ms."
            self.controller.set_status(msg)
        except Exception as e:
            self.controller.set_status("Decryption failed")
            messagebox.showerror("Decryption Error", str(e))

    def encrypt_file_action(self):
        try:
            key = self.get_validated_key()
            src = self.src_file_entry.get().strip()
            dst = self.dst_file_entry.get().strip()
            
            if not src or not dst:
                raise ValueError("Please specify both source file and destination path.")
            if src == dst:
                raise ValueError("Source path and destination path cannot be the same. Overwrites are blocked.")
                
            self.controller.set_status("Encrypting file...", is_busy=True)
            stats = AESEngine.encrypt_file(src, dst, key)
            
            msg = f"File encrypted in {stats['time_ms']:.3f}ms. Total size: {stats['output_size']} bytes."
            self.controller.set_status(msg)
            messagebox.showinfo("Success", f"File encrypted successfully!\nSaved to: {dst}")
        except Exception as e:
            self.controller.set_status("File encryption failed")
            messagebox.showerror("File Error", str(e))

    def decrypt_file_action(self):
        try:
            key = self.get_validated_key()
            src = self.src_file_entry.get().strip()
            dst = self.dst_file_entry.get().strip()
            
            if not src or not dst:
                raise ValueError("Please specify both source file and destination path.")
            if src == dst:
                raise ValueError("Source path and destination path cannot be the same. Overwrites are blocked.")
                
            self.controller.set_status("Decrypting file...", is_busy=True)
            stats = AESEngine.decrypt_file(src, dst, key)
            
            msg = f"File decrypted in {stats['time_ms']:.3f}ms. Size: {stats['output_size']} bytes."
            self.controller.set_status(msg)
            messagebox.showinfo("Success", f"File decrypted successfully!\nRestored to: {dst}")
        except Exception as e:
            self.controller.set_status("File decryption failed")
            messagebox.showerror("File Error", str(e))

    def clear_text_fields(self):
        self.text_input.delete("1.0", tk.END)
        self.text_output.delete("1.0", tk.END)

    def refresh(self):
        """Standard refresh hook."""
        pass
