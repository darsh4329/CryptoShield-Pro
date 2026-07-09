import pytest
import os
import json
from cryptoshield.crypto.vault import VaultEngine
import cryptoshield.config

@pytest.fixture(autouse=True)
def setup_temp_db(tmp_path, monkeypatch):
    """Overrides the default SQLite database path with a temporary mock path."""
    temp_db = tmp_path / "temp_vault.db"
    monkeypatch.setattr(cryptoshield.crypto.vault, "VAULT_DB_FILE", temp_db)
    monkeypatch.setattr(cryptoshield.config, "VAULT_DB_FILE", temp_db)

def test_vault_flow():
    # 1. Initially should not be configured
    assert VaultEngine.is_vault_initialized() is False
    
    # 2. Initialize vault
    master_pw = "SuperSecurePassword123!"
    VaultEngine.initialize_vault(master_pw)
    assert VaultEngine.is_vault_initialized() is True
    
    # 3. Unlock vault
    # Wrong password
    key_fail = VaultEngine.unlock_vault("wrongpassword")
    assert key_fail is None
    
    # Correct password
    key = VaultEngine.unlock_vault(master_pw)
    assert key is not None
    assert len(key) == 32 # 256 bits
    
    # 4. CRUD operations
    # List records (initially empty)
    recs = VaultEngine.list_records(key)
    assert len(recs) == 0
    
    # Add record
    cred_payload = {
        "title": "GitHub",
        "username": "coder_bob",
        "password": "supersecretpassword",
        "url": "https://github.com",
        "notes": "bob's main coding account"
    }
    VaultEngine.add_record(key, "credential", cred_payload)
    
    # Verify added record
    recs = VaultEngine.list_records(key)
    assert len(recs) == 1
    assert recs[0]["title"] == "GitHub"
    assert recs[0]["username"] == "coder_bob"
    assert recs[0]["password"] == "supersecretpassword"
    assert recs[0]["type"] == "credential"
    
    # Update record
    updated_payload = cred_payload.copy()
    updated_payload["password"] = "newpassword999"
    rec_id = recs[0]["id"]
    VaultEngine.update_record(key, rec_id, updated_payload)
    
    # Verify update
    recs = VaultEngine.list_records(key)
    assert recs[0]["password"] == "newpassword999"
    
    # 5. Password rotation
    new_master_pw = "RotatedSecurePassword456!"
    VaultEngine.change_master_password(key, new_master_pw)
    
    # Unlock with old password should fail
    key_fail_rotated = VaultEngine.unlock_vault(master_pw)
    assert key_fail_rotated is None
    
    # Unlock with new password should succeed
    key_new = VaultEngine.unlock_vault(new_master_pw)
    assert key_new is not None
    
    # Records should still decrypt successfully
    recs = VaultEngine.list_records(key_new)
    assert len(recs) == 1
    assert recs[0]["password"] == "newpassword999"
    
    # Delete record
    VaultEngine.delete_record(rec_id)
    recs = VaultEngine.list_records(key_new)
    assert len(recs) == 0
