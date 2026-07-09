import tkinter as tk
import ttkbootstrap as tb
from ttkbootstrap.constants import *

from cryptoshield.gui.styles import COLOR_CYBER_BLUE, COLOR_CYBER_GREEN, COLOR_TEXT_MUTED

class AboutPage(tb.Frame):
    """
    Technical About view detailing cryptographic configurations, algorithms standards,
    and FIPS compliance details for internship portfolio evaluations.
    """
    def __init__(self, parent, controller):
        super().__init__(parent, padding=10)
        self.controller = controller
        
        self.setup_ui()
        
    def setup_ui(self):
        # Center contents
        self.columnconfigure(0, weight=1)
        
        # Header banner
        header = tb.Frame(self, padding=10)
        header.pack(fill=X, side=TOP)
        
        tb.Label(header, text="⚔️ CRYPTOSHIELD PRO SECURITY ARCHITECTURE", font=("Helvetica", 14, "bold"), bootstyle="primary").pack(anchor=W)
        tb.Label(header, text="Version 1.0.0 (FIPS-compliant structures)", font=("Helvetica", 9, "italic"), foreground=COLOR_TEXT_MUTED).pack(anchor=W)
        
        # Scrollable container for technical specs
        canvas_container = tb.Frame(self)
        canvas_container.pack(fill=BOTH, expand=True, pady=10)
        
        # Scrolled Text panel (Read-only) for architecture guidelines
        info_panel = tk.Text(
            canvas_container,
            font=("Helvetica", 10),
            bg="#0C1017",
            fg="#E2E8F0",
            relief=tk.FLAT,
            wrap=tk.WORD,
            padx=15,
            pady=15
        )
        info_panel.pack(fill=BOTH, expand=True)
        
        # Insert styled details
        info_text = (
            "CryptoShield Pro is an industry-grade, educational cryptography suite designed to "
            "demonstrate modern, highly secure cryptographic primitives and zero-knowledge storage mechanisms.\n\n"
            "-----------------------------------------------------------------------------------------\n"
            "🛡️ SPECIFICATION SUMMARY\n"
            "-----------------------------------------------------------------------------------------\n"
            "• AES Cipher Engine:\n"
            "  - Protocol: Galois/Counter Mode (AES-GCM).\n"
            "  - Primitives: AES-128, AES-192, and AES-256 bit key sizes.\n"
            "  - Security: Authenticated Encryption with Associated Data (AEAD). Provides confidentiality "
            "    and integrity assurance. Employs 12-byte secure random nonces via python 'secrets'.\n\n"
            "• RSA Cipher Engine:\n"
            "  - Protocol: Optimal Asymmetric Encryption Padding (RSA-OAEP) with SHA-256 digest.\n"
            "  - Key Sizes: 2048, 3072, and 4096-bit key pair generators.\n"
            "  - Fingerprinting: Double validation via SHA-256 and MD5 key fingerprint calculations.\n\n"
            "• Digital Signatures:\n"
            "  - Protocol: Probabilistic Signature Scheme (RSA-PSS) padding.\n"
            "  - Hashing: SHA-256 text and stream-based files hashing. Prevents payload manipulation.\n\n"
            "• Hybrid Envelope Cryptosystem:\n"
            "  - Design: Standard digital envelope structure.\n"
            "  - Operation: Encrypts bulk files with a randomized symmetric AES-256-GCM key, then wraps "
            "    the symmetric key using RSA-OAEP. Ensures both speeds and key distribution safety.\n\n"
            "• Secure Vault:\n"
            "  - Design: Zero-Knowledge database mapping in SQLite.\n"
            "  - Key Derivation: Password-Based Key Derivation Function 2 (PBKDF2) using HMAC-SHA256, "
            "    100,000 hashing iterations, and a cryptographically secure 16-byte random salt.\n"
            "  - Encryption: All credentials, URLs, and notes are encrypted row-by-row with AES-256-GCM. "
            "    No plaintext logs, keys, or passwords are saved to disk.\n\n"
            "• Secure Deletion (File Shredder):\n"
            "  - Algorithm: Multi-pass overwriting anti-forensics wipe (Pass 1: 0x00, Pass 2: 0xFF, Pass 3: Random), "
            "    followed by physical sector fsync flushing, truncation to 0 bytes, and random file renaming.\n\n"
            "-----------------------------------------------------------------------------------------\n"
            "🏫 PORTFOLIO & AUDIT GUIDELINES\n"
            "-----------------------------------------------------------------------------------------\n"
            "This application follows guidelines for cryptographic safety: avoiding obsolete algorithms "
            "(like MD5/SHA-1 for security signatures), preventing memory leak vulnerabilities by scrubbing keys, "
            "and employing FIPS-recommended key sizes (minimum RSA-2048, AES-128).\n\n"
            "Developed as a cybersecurity engineering showcase."
        )
        
        info_panel.insert(tk.END, info_text)
        info_panel.config(state=tk.DISABLED)

    def refresh(self):
        """Standard refresh hook."""
        pass
