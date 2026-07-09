import json
import sqlite3
import secrets
from typing import List, Dict, Any, Tuple, Optional
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256
from Crypto.Cipher import AES
from cryptoshield.logger import log_event
from cryptoshield.config import VAULT_DB_FILE

class VaultEngine:
    @staticmethod
    def derive_key(password: str, salt: bytes) -> bytes:
        """Derive a 256-bit AES key from the master password using PBKDF2."""
        # Use 100,000 iterations of HMAC-SHA256
        return PBKDF2(password, salt, dkLen=32, count=100000, hmac_hash_module=SHA256)

    @classmethod
    def initialize_vault(cls, master_password: str) -> None:
        """Creates the database and initializes the master credentials verifier."""
        salt = secrets.token_bytes(16)
        key = cls.derive_key(master_password, salt)
        
        # Create verifier token
        verify_token = b"CryptoShieldVaultVerifyToken"
        nonce = secrets.token_bytes(12)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(verify_token)
        
        conn = sqlite3.connect(VAULT_DB_FILE)
        cursor = conn.cursor()
        
        # Create tables
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                salt BLOB,
                verifier_nonce BLOB,
                verifier_tag BLOB,
                verifier_ciphertext BLOB
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                type TEXT, -- 'credential' or 'note'
                encrypted_payload BLOB,
                nonce BLOB,
                tag BLOB
            )
        """)
        
        # Save verifier
        cursor.execute("INSERT OR REPLACE INTO meta (id, salt, verifier_nonce, verifier_tag, verifier_ciphertext) VALUES (1, ?, ?, ?, ?)",
                       (salt, nonce, tag, ciphertext))
        
        conn.commit()
        conn.close()
        log_event("Initialized new secure vault database.")

    @classmethod
    def is_vault_initialized(cls) -> bool:
        """Checks if the vault SQLite database exists and has been configured."""
        if not VAULT_DB_FILE.exists():
            return False
        try:
            conn = sqlite3.connect(VAULT_DB_FILE)
            cursor = conn.cursor()
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='meta'")
            res = cursor.fetchone()
            if not res:
                conn.close()
                return False
            cursor.execute("SELECT COUNT(*) FROM meta")
            count = cursor.fetchone()[0]
            conn.close()
            return count > 0
        except Exception:
            return False

    @classmethod
    def unlock_vault(cls, master_password: str) -> Optional[bytes]:
        """
        Attempts to unlock the vault.
        Returns the derived 256-bit encryption key if successful, or None if incorrect.
        """
        if not cls.is_vault_initialized():
            return None
            
        try:
            conn = sqlite3.connect(VAULT_DB_FILE)
            cursor = conn.cursor()
            cursor.execute("SELECT salt, verifier_nonce, verifier_tag, verifier_ciphertext FROM meta WHERE id=1")
            row = cursor.fetchone()
            conn.close()
            
            if not row:
                return None
                
            salt, nonce, tag, ciphertext = row
            key = cls.derive_key(master_password, salt)
            
            # Verify key by trying to decrypt the token
            cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
            decrypted = cipher.decrypt_and_verify(ciphertext, tag)
            
            if decrypted == b"CryptoShieldVaultVerifyToken":
                log_event("Vault unlocked successfully.")
                return key
        except Exception as e:
            log_event(f"Vault unlock attempt failed: {str(e)}", "warning")
            
        return None

    @staticmethod
    def add_record(key: bytes, rectype: str, payload: Dict[str, Any]) -> None:
        """Encrypts and adds a record (credential or note) to the vault."""
        # Serialize payload to JSON string
        data = json.dumps(payload).encode("utf-8")
        
        # Encrypt with AES-256-GCM
        nonce = secrets.token_bytes(12)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(data)
        
        conn = sqlite3.connect(VAULT_DB_FILE)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO records (type, encrypted_payload, nonce, tag) VALUES (?, ?, ?, ?)",
            (rectype, ciphertext, nonce, tag)
        )
        conn.commit()
        conn.close()
        log_event(f"Added new secure {rectype} record to vault.")

    @staticmethod
    def list_records(key: bytes) -> List[Dict[str, Any]]:
        """Decrypts and returns all records from the vault."""
        conn = sqlite3.connect(VAULT_DB_FILE)
        cursor = conn.cursor()
        cursor.execute("SELECT id, type, encrypted_payload, nonce, tag FROM records")
        rows = cursor.fetchall()
        conn.close()
        
        decrypted_records = []
        for row in rows:
            rec_id, rectype, ciphertext, nonce, tag = row
            try:
                cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
                data = cipher.decrypt_and_verify(ciphertext, tag)
                payload = json.loads(data.decode("utf-8"))
                
                # Append DB metadata
                payload["id"] = rec_id
                payload["type"] = rectype
                decrypted_records.append(payload)
            except Exception as e:
                # Log corruption or decryption failure of single record
                log_event(f"Failed to decrypt vault record ID {rec_id}: {str(e)}", "error")
                
        return decrypted_records

    @staticmethod
    def update_record(key: bytes, record_id: int, payload: Dict[str, Any]) -> None:
        """Updates and re-encrypts an existing record in the vault."""
        data = json.dumps(payload).encode("utf-8")
        
        nonce = secrets.token_bytes(12)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(data)
        
        conn = sqlite3.connect(VAULT_DB_FILE)
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE records SET encrypted_payload=?, nonce=?, tag=? WHERE id=?",
            (ciphertext, nonce, tag, record_id)
        )
        conn.commit()
        conn.close()
        log_event(f"Updated vault record ID {record_id}.")

    @staticmethod
    def delete_record(record_id: int) -> None:
        """Deletes a record from the vault by its ID."""
        conn = sqlite3.connect(VAULT_DB_FILE)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM records WHERE id=?", (record_id,))
        conn.commit()
        conn.close()
        log_event(f"Deleted vault record ID {record_id}.")
        
    @classmethod
    def change_master_password(cls, old_key: bytes, new_password: str) -> None:
        """Re-encrypts the entire database with a new derived key from the new master password."""
        # 1. Fetch and decrypt all records using old key
        records = cls.list_records(old_key)
        
        # 2. Derive new key and save new verifier
        salt = secrets.token_bytes(16)
        new_key = cls.derive_key(new_password, salt)
        
        verify_token = b"CryptoShieldVaultVerifyToken"
        nonce = secrets.token_bytes(12)
        cipher = AES.new(new_key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(verify_token)
        
        conn = sqlite3.connect(VAULT_DB_FILE)
        cursor = conn.cursor()
        
        # Update meta verifier
        cursor.execute("UPDATE meta SET salt=?, verifier_nonce=?, verifier_tag=?, verifier_ciphertext=? WHERE id=1",
                       (salt, nonce, tag, ciphertext))
        
        # 3. Re-encrypt and insert each record
        for record in records:
            rec_id = record["id"]
            rectype = record["type"]
            # Remove keys added dynamically
            payload = {k: v for k, v in record.items() if k not in ("id", "type")}
            
            # Encrypt with new key
            rec_data = json.dumps(payload).encode("utf-8")
            rec_nonce = secrets.token_bytes(12)
            rec_cipher = AES.new(new_key, AES.MODE_GCM, nonce=rec_nonce)
            rec_ciphertext, rec_tag = rec_cipher.encrypt_and_digest(rec_data)
            
            cursor.execute(
                "UPDATE records SET encrypted_payload=?, nonce=?, tag=? WHERE id=?",
                (rec_ciphertext, rec_nonce, rec_tag, rec_id)
            )
            
        conn.commit()
        conn.close()
        log_event("Vault master password changed. Database re-encrypted.")
