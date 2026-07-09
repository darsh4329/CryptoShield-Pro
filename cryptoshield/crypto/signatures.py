import time
from typing import Tuple, Dict, Any
from Crypto.PublicKey import RSA
from Crypto.Signature import pss
from Crypto.Hash import SHA256
import base64
from cryptoshield.logger import log_event

class SignatureEngine:
    @staticmethod
    def sign_text(text: str, private_key_pem: str) -> Tuple[str, Dict[str, Any]]:
        """
        Signs a text string using the private key with RSA-PSS padding.
        Returns:
            Tuple: (signature_b64, performance_stats)
        """
        start_time = time.perf_counter()
        
        # 1. Convert text to bytes and create SHA-256 hash object
        data_bytes = text.encode("utf-8")
        h = SHA256.new(data_bytes)
        
        # 2. Load private key and sign hash
        try:
            private_key = RSA.import_key(private_key_pem)
            if not private_key.has_private():
                raise ValueError("The provided key is a public key, not a private key.")
            
            signature = pss.new(private_key).sign(h)
            signature_b64 = base64.b64encode(signature).decode("utf-8")
        except Exception as e:
            log_event(f"Text signing failed: {str(e)}", "error")
            raise ValueError(f"Failed to sign text: {str(e)}")
            
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        stats = {
            "time_ms": elapsed_ms,
            "signature_bytes": len(signature),
            "key_size": private_key.size_in_bits()
        }
        
        log_event(f"Signed text using RSA-{private_key.size_in_bits()} in {elapsed_ms:.3f}ms")
        return signature_b64, stats

    @staticmethod
    def verify_text(text: str, signature_b64: str, public_key_pem: str) -> Tuple[bool, Dict[str, Any]]:
        """
        Verifies a signature against text using a public key and RSA-PSS.
        """
        start_time = time.perf_counter()
        
        data_bytes = text.encode("utf-8")
        h = SHA256.new(data_bytes)
        
        try:
            public_key = RSA.import_key(public_key_pem)
            signature = base64.b64decode(signature_b64.encode("utf-8"))
            verifier = pss.new(public_key)
            verifier.verify(h, signature)
            verified = True
            log_event(f"Text signature verified successfully.")
        except (ValueError, TypeError) as e:
            # Integrity check failed
            verified = False
            log_event(f"Text signature verification failed: invalid signature or tampered data", "warning")
            
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        stats = {
            "time_ms": elapsed_ms,
            "verified": verified
        }
        return verified, stats

    @staticmethod
    def sign_file(file_path: str, private_key_pem: str, chunk_size: int = 65536) -> Tuple[str, Dict[str, Any]]:
        """
        Signs a file by hashing it in chunks and then signing the hash with the private key.
        """
        start_time = time.perf_counter()
        
        h = SHA256.new()
        total_size = 0
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                h.update(chunk)
                total_size += len(chunk)
                
        try:
            private_key = RSA.import_key(private_key_pem)
            signature = pss.new(private_key).sign(h)
            signature_b64 = base64.b64encode(signature).decode("utf-8")
        except Exception as e:
            log_event(f"File signing failed: {str(e)}", "error")
            raise ValueError(f"Failed to sign file: {str(e)}")
            
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        stats = {
            "time_ms": elapsed_ms,
            "file_size_bytes": total_size,
            "signature_bytes": len(signature)
        }
        log_event(f"Signed file '{file_path}' ({total_size} bytes) using RSA-{private_key.size_in_bits()} in {elapsed_ms:.3f}ms")
        return signature_b64, stats

    @staticmethod
    def verify_file(file_path: str, signature_b64: str, public_key_pem: str, chunk_size: int = 65536) -> Tuple[bool, Dict[str, Any]]:
        """
        Verifies a file signature by hashing it in chunks and verifying with the public key.
        """
        start_time = time.perf_counter()
        
        h = SHA256.new()
        total_size = 0
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                h.update(chunk)
                total_size += len(chunk)
                
        try:
            public_key = RSA.import_key(public_key_pem)
            signature = base64.b64decode(signature_b64.encode("utf-8"))
            verifier = pss.new(public_key)
            verifier.verify(h, signature)
            verified = True
            log_event(f"File '{file_path}' signature verified successfully.")
        except (ValueError, TypeError) as e:
            verified = False
            log_event(f"File '{file_path}' signature verification failed: mismatch/tampering", "warning")
            
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        stats = {
            "time_ms": elapsed_ms,
            "file_size_bytes": total_size,
            "verified": verified
        }
        return verified, stats
