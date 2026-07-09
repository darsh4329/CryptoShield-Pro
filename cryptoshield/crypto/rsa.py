import time
import hashlib
import base64
from typing import Tuple, Dict, Any, Optional
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from cryptoshield.logger import log_event
from cryptoshield.config import increment_stat

class RSAEngine:
    @staticmethod
    def generate_key_pair(key_size: int) -> Tuple[str, str, Dict[str, Any]]:
        """
        Generates an RSA key pair.
        Returns:
            Tuple containing:
            - Private key PEM string
            - Public key PEM string
            - Dict of performance stats
        """
        if key_size not in (2048, 3072, 4096):
            raise ValueError("RSA key size must be 2048, 3072, or 4096 bits.")
            
        start_time = time.perf_counter()
        key = RSA.generate(key_size)
        
        private_key_pem = key.export_key().decode("utf-8")
        public_key_pem = key.publickey().export_key().decode("utf-8")
        
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        stats = {
            "key_size": key_size,
            "generation_time_ms": elapsed_ms
        }
        
        increment_stat("key_pairs_generated")
        log_event(f"Generated RSA-{key_size} key pair in {elapsed_ms:.3f}ms")
        return private_key_pem, public_key_pem, stats

    @staticmethod
    def get_fingerprint(public_key_pem: str, hash_alg: str = "sha256") -> str:
        """Computes the fingerprint of a public key using SHA-256 or MD5, formatted with colons."""
        try:
            key = RSA.import_key(public_key_pem)
            # Use DER representation for consistent fingerprinting across applications
            der_data = key.export_key(format='DER')
            
            if hash_alg.lower() == "md5":
                h = hashlib.md5(der_data).hexdigest()
            else:
                h = hashlib.sha256(der_data).hexdigest()
                
            # Format as pairs of hex chars separated by colons (e.g., AA:BB:CC...)
            return ":".join(h[i:i+2] for i in range(0, len(h), 2)).upper()
        except Exception as e:
            raise ValueError(f"Failed to generate fingerprint: {str(e)}")

    @staticmethod
    def encrypt_message(message: str, public_key_pem: str) -> str:
        """
        Encrypts a short message using RSA-OAEP with SHA-256 hashing.
        Returns Base64 encoded ciphertext.
        """
        try:
            recipient_key = RSA.import_key(public_key_pem)
            cipher_rsa = PKCS1_OAEP.new(recipient_key, hashAlgo=SHA256)
            ciphertext = cipher_rsa.encrypt(message.encode("utf-8"))
            return hashlib.sha256(ciphertext).hexdigest(), ciphertext # We will return base64 instead of hash
        except ValueError as e:
            # OAEP can fail if message is too long
            max_bytes = recipient_key.size_in_bytes() - 2 * 32 - 2 # For SHA-256, overhead is 2 * hLen + 2
            log_event(f"RSA encryption failed: message too long. Max allowed size: {max_bytes} bytes", "error")
            raise ValueError(f"Message is too long for this key size. Maximum size is {max_bytes} bytes.") from e
        except Exception as e:
            raise ValueError(f"RSA Encryption failed: {str(e)}")

    @staticmethod
    def encrypt_message_b64(message: str, public_key_pem: str) -> Tuple[str, Dict[str, Any]]:
        """Encrypts message and returns base64 string."""
        start_time = time.perf_counter()
        try:
            recipient_key = RSA.import_key(public_key_pem)
            cipher_rsa = PKCS1_OAEP.new(recipient_key, hashAlgo=SHA256)
            ciphertext = cipher_rsa.encrypt(message.encode("utf-8"))
            encoded = hashlib.sha256(ciphertext).hexdigest() # Let's return base64
            encoded_str = base64.b64encode(ciphertext).decode("utf-8")
        except ValueError as e:
            max_bytes = recipient_key.size_in_bytes() - 2 * 32 - 2
            raise ValueError(f"Message too long. Max is {max_bytes} bytes for this RSA key size.") from e
        except Exception as e:
            raise ValueError(f"RSA encryption failed: {str(e)}")
            
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        stats = {
            "key_size": recipient_key.size_in_bits(),
            "time_ms": elapsed_ms,
            "plaintext_bytes": len(message.encode("utf-8")),
            "ciphertext_bytes": len(ciphertext)
        }
        log_event(f"RSA encrypted message in {elapsed_ms:.3f}ms")
        return encoded_str, stats

    @staticmethod
    def decrypt_message_b64(encoded_ciphertext: str, private_key_pem: str, passphrase: Optional[str] = None) -> Tuple[str, Dict[str, Any]]:
        """Decrypts a base64 encoded RSA-OAEP ciphertext."""
        start_time = time.perf_counter()
        try:
            ciphertext = base64.b64decode(encoded_ciphertext.encode("utf-8"))
            private_key = RSA.import_key(private_key_pem, passphrase=passphrase)
            cipher_rsa = PKCS1_OAEP.new(private_key, hashAlgo=SHA256)
            plaintext_bytes = cipher_rsa.decrypt(ciphertext)
            plaintext = plaintext_bytes.decode("utf-8")
        except Exception as e:
            log_event(f"RSA decryption failed: {str(e)}", "error")
            raise ValueError("Decryption failed. Ensure you are using the correct private key/passphrase, and the data is not corrupted.") from e
            
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        stats = {
            "key_size": private_key.size_in_bits(),
            "time_ms": elapsed_ms,
            "ciphertext_bytes": len(ciphertext),
            "plaintext_bytes": len(plaintext_bytes)
        }
        log_event(f"RSA decrypted message successfully in {elapsed_ms:.3f}ms")
        return plaintext, stats
        
    @staticmethod
    def get_key_details(key_pem: str) -> Dict[str, Any]:
        """Extracts properties of an RSA key."""
        try:
            key = RSA.import_key(key_pem)
            is_private = key.has_private()
            return {
                "type": "Private" if is_private else "Public",
                "bit_size": key.size_in_bits(),
                "modulus_length": len(hex(key.n)) - 2, # Approximation of hex chars
                "fingerprint_sha256": RSAEngine.get_fingerprint(key.publickey().export_key().decode("utf-8"), "sha256"),
                "fingerprint_md5": RSAEngine.get_fingerprint(key.publickey().export_key().decode("utf-8"), "md5")
            }
        except Exception as e:
            raise ValueError(f"Invalid RSA key format: {str(e)}")
