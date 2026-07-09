import time
import struct
import secrets
from typing import Dict, Any, Tuple
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Hash import SHA256
import hashlib
from cryptoshield.logger import log_event
from cryptoshield.config import increment_stat

class HybridEngine:
    @staticmethod
    def encrypt_file(
        input_path: str,
        output_path: str,
        recipient_public_key_pem: str,
        aes_key_size_bits: int = 256
    ) -> Dict[str, Any]:
        """
        Encrypts a file using Hybrid Cryptography (AES-GCM + RSA-OAEP).
        
        Saves a binary envelope format:
        [RSA encrypted key length: 4 bytes] + [RSA encrypted key] + [Nonce: 12 bytes] + [Tag: 16 bytes] + [Ciphertext]
        """
        start_time = time.perf_counter()
        
        # 1. Generate secure symmetric AES key
        aes_key = secrets.token_bytes(aes_key_size_bits // 8)
        
        # 2. Encrypt file content with AES-GCM
        with open(input_path, "rb") as f:
            plaintext = f.read()
            
        nonce = secrets.token_bytes(12)
        aes_cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = aes_cipher.encrypt_and_digest(plaintext)
        
        # 3. Encrypt the AES key with the recipient's RSA public key using RSA-OAEP
        try:
            recipient_key = RSA.import_key(recipient_public_key_pem)
            rsa_cipher = PKCS1_OAEP.new(recipient_key, hashAlgo=SHA256)
            encrypted_aes_key = rsa_cipher.encrypt(aes_key)
        except Exception as e:
            log_event(f"Hybrid encryption failed during key wrap: {str(e)}", "error")
            raise ValueError(f"Failed to encrypt AES key with RSA: {str(e)}")
            
        # 4. Write binary package
        # Format:
        # 4 bytes: length of encrypted_aes_key (uint32)
        # N bytes: encrypted_aes_key
        # 12 bytes: GCM nonce
        # 16 bytes: GCM tag
        # Remaining: AES ciphertext
        enc_key_len = len(encrypted_aes_key)
        
        with open(output_path, "wb") as f:
            f.write(struct.pack(">I", enc_key_len))
            f.write(encrypted_aes_key)
            f.write(nonce)
            f.write(tag)
            f.write(ciphertext)
            
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        stats = {
            "aes_key_size": aes_key_size_bits,
            "rsa_key_size": recipient_key.size_in_bits(),
            "time_ms": elapsed_ms,
            "input_size": len(plaintext),
            "output_size": 4 + enc_key_len + len(nonce) + len(tag) + len(ciphertext)
        }
        
        increment_stat("encrypted_files")
        log_event(f"Hybrid encrypted '{input_path}' -> '{output_path}' in {elapsed_ms:.3f}ms")
        return stats

    @staticmethod
    def decrypt_file(
        input_path: str,
        output_path: str,
        private_key_pem: str,
        passphrase: str = None
    ) -> Dict[str, Any]:
        """
        Decrypts a hybrid envelope file using the recipient's RSA private key.
        """
        start_time = time.perf_counter()
        
        # 1. Load private key
        try:
            private_key = RSA.import_key(private_key_pem, passphrase=passphrase)
        except Exception as e:
            log_event(f"Hybrid decryption failed - RSA private key load error: {str(e)}", "error")
            raise ValueError(f"Invalid private key / passphrase: {str(e)}")
            
        # 2. Read binary package
        with open(input_path, "rb") as f:
            # Read encrypted AES key length
            key_len_bytes = f.read(4)
            if len(key_len_bytes) < 4:
                raise ValueError("Corrupt file package: failed to read envelope structure.")
                
            enc_key_len = struct.unpack(">I", key_len_bytes)[0]
            
            # Read encrypted AES key
            encrypted_aes_key = f.read(enc_key_len)
            if len(encrypted_aes_key) < enc_key_len:
                raise ValueError("Corrupt file package: key length mismatch.")
                
            # Read GCM nonce and tag
            nonce = f.read(12)
            tag = f.read(16)
            if len(nonce) < 12 or len(tag) < 16:
                raise ValueError("Corrupt file package: missing encryption metadata.")
                
            # Read remaining ciphertext
            ciphertext = f.read()
            
        # 3. Decrypt the AES key
        try:
            rsa_cipher = PKCS1_OAEP.new(private_key, hashAlgo=SHA256)
            aes_key = rsa_cipher.decrypt(encrypted_aes_key)
        except Exception as e:
            log_event(f"Hybrid decryption failed during key unwrap: {str(e)}", "error")
            raise ValueError("Decryption failed: failed to decrypt the symmetric key. Ensure you are using the correct private key.")
            
        # 4. Decrypt file data using AES key
        try:
            aes_cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
            plaintext = aes_cipher.decrypt_and_verify(ciphertext, tag)
        except ValueError as e:
            log_event(f"Hybrid decryption failed: data integrity check failed", "error")
            raise ValueError("Decryption failed: file content is modified or has failed the integrity checks.") from e
            
        # 5. Write plaintext file
        with open(output_path, "wb") as f:
            f.write(plaintext)
            
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        stats = {
            "aes_key_size": len(aes_key) * 8,
            "rsa_key_size": private_key.size_in_bits(),
            "time_ms": elapsed_ms,
            "input_size": 4 + enc_key_len + len(nonce) + len(tag) + len(ciphertext),
            "output_size": len(plaintext)
        }
        
        increment_stat("decrypted_files")
        log_event(f"Hybrid decrypted '{input_path}' -> '{output_path}' in {elapsed_ms:.3f}ms")
        return stats
