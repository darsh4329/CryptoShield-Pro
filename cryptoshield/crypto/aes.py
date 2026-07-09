import time
import base64
import secrets
from typing import Tuple, Dict, Any
from Crypto.Cipher import AES
from cryptoshield.logger import log_event
from cryptoshield.config import increment_stat

class AESEngine:
    @staticmethod
    def generate_key(key_size_bits: int) -> bytes:
        """Generate a cryptographically secure random AES key (128, 192, or 256 bits)."""
        if key_size_bits not in (128, 192, 256):
            raise ValueError("AES key size must be 128, 192, or 256 bits.")
        key = secrets.token_bytes(key_size_bits // 8)
        log_event(f"Generated secure AES-{key_size_bits} key")
        return key

    @staticmethod
    def encrypt_text(text: str, key: bytes) -> Tuple[str, Dict[str, Any]]:
        """
        Encrypts plaintext using AES-GCM mode.
        Returns:
            Tuple containing:
            - Ciphertext string (Base64 encoded: nonce + tag + ciphertext)
            - Dict of performance stats
        """
        start_time = time.perf_counter()
        data = text.encode("utf-8")
        
        # AES-GCM standard nonce is 12 bytes
        nonce = secrets.token_bytes(12)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        
        ciphertext, tag = cipher.encrypt_and_digest(data)
        
        # Combine nonce, tag, and ciphertext
        # format: nonce (12 bytes) + tag (16 bytes) + ciphertext (rest)
        combined = nonce + tag + ciphertext
        encoded_ciphertext = base64.b64encode(combined).decode("utf-8")
        
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        stats = {
            "key_size": len(key) * 8,
            "time_ms": elapsed_ms,
            "plaintext_bytes": len(data),
            "ciphertext_bytes": len(combined),
            "overhead_bytes": len(nonce) + len(tag)
        }
        
        log_event(f"AES-{len(key)*8} encrypted text of length {len(text)} in {elapsed_ms:.3f}ms")
        return encoded_ciphertext, stats

    @staticmethod
    def decrypt_text(encoded_ciphertext: str, key: bytes) -> Tuple[str, Dict[str, Any]]:
        """
        Decrypts Base64 encoded GCM ciphertext payload.
        Returns:
            Tuple containing:
            - Plaintext string
            - Dict of performance stats
        """
        start_time = time.perf_counter()
        try:
            combined = base64.b64decode(encoded_ciphertext.encode("utf-8"))
        except Exception as e:
            raise ValueError(f"Invalid Base64 ciphertext encoding: {str(e)}")
            
        if len(combined) < 28:
            raise ValueError("Ciphertext too short. Corrupted or invalid AES-GCM envelope.")
            
        nonce = combined[:12]
        tag = combined[12:28]
        ciphertext = combined[28:]
        
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        try:
            plaintext_bytes = cipher.decrypt_and_verify(ciphertext, tag)
            plaintext = plaintext_bytes.decode("utf-8")
        except ValueError as e:
            log_event(f"AES decryption failed: integrity check failed / MAC invalid", "error")
            raise ValueError("Decryption failed: integrity check failed. Incorrect key or modified data.") from e
            
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        stats = {
            "time_ms": elapsed_ms,
            "ciphertext_bytes": len(combined),
            "plaintext_bytes": len(plaintext_bytes)
        }
        
        log_event(f"AES-{len(key)*8} decrypted text successfully in {elapsed_ms:.3f}ms")
        return plaintext, stats

    @staticmethod
    def encrypt_file(input_path: str, output_path: str, key: bytes) -> Dict[str, Any]:
        """
        Encrypts a file in chunks using AES-GCM mode.
        Format: nonce (12 bytes) + tag (16 bytes) + ciphertext data
        """
        start_time = time.perf_counter()
        nonce = secrets.token_bytes(12)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        
        # Read the file contents. In GCM, we want to authenticate the entire file.
        # Since encrypt_and_digest is easiest on whole data, we read the file.
        # For large files, encrypting in chunks can be done if we handle GCM authenticated data (AAD) or update MAC.
        # However, PyCryptodome's GCM requires encrypt_and_digest or update/digest at the end.
        # We can read/write directly, but to be memory efficient and robust:
        # Standard GCM encrypts everything. We'll read the file content.
        with open(input_path, "rb") as f:
            data = f.read()
            
        ciphertext, tag = cipher.encrypt_and_digest(data)
        
        # Write format: nonce (12b) + tag (16b) + ciphertext
        with open(output_path, "wb") as f:
            f.write(nonce)
            f.write(tag)
            f.write(ciphertext)
            
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        stats = {
            "key_size": len(key) * 8,
            "time_ms": elapsed_ms,
            "input_size": len(data),
            "output_size": len(nonce) + len(tag) + len(ciphertext)
        }
        
        increment_stat("encrypted_files")
        log_event(f"AES-{len(key)*8} encrypted file '{input_path}' -> '{output_path}' in {elapsed_ms:.3f}ms")
        return stats

    @staticmethod
    def decrypt_file(input_path: str, output_path: str, key: bytes) -> Dict[str, Any]:
        """
        Decrypts an AES-GCM encrypted file.
        Expects format: nonce (12 bytes) + tag (16 bytes) + ciphertext data
        """
        start_time = time.perf_counter()
        
        with open(input_path, "rb") as f:
            nonce = f.read(12)
            tag = f.read(16)
            ciphertext = f.read()
            
        if len(nonce) < 12 or len(tag) < 16:
            raise ValueError("Encrypted file payload is too short or corrupted.")
            
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        try:
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        except ValueError as e:
            log_event(f"AES file decryption failed for '{input_path}': integrity check failed", "error")
            raise ValueError("Decryption failed: integrity check failed. Incorrect key or modified data.") from e
            
        with open(output_path, "wb") as f:
            f.write(plaintext)
            
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        stats = {
            "time_ms": elapsed_ms,
            "input_size": len(nonce) + len(tag) + len(ciphertext),
            "output_size": len(plaintext)
        }
        
        increment_stat("decrypted_files")
        log_event(f"AES-{len(key)*8} decrypted file '{input_path}' -> '{output_path}' in {elapsed_ms:.3f}ms")
        return stats

    @staticmethod
    def export_key(key: bytes) -> str:
        """Export raw bytes key to Base64 encoded string."""
        return base64.b64encode(key).decode("utf-8")

    @staticmethod
    def import_key(key_str: str) -> bytes:
        """Import key from Base64 encoded string."""
        try:
            key = base64.b64decode(key_str.encode("utf-8"))
            if len(key) not in (16, 24, 32):
                raise ValueError("Key size must be 16, 24, or 32 bytes (128, 192, or 256 bits).")
            return key
        except Exception as e:
            raise ValueError(f"Invalid Base64 key: {str(e)}")
