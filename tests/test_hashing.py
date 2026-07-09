import pytest
import os
import hashlib
from cryptoshield.crypto.hashing import HashEngine

def test_text_hashing():
    text = "Hello CryptoShield Pro"
    
    # SHA-256
    digest_256, stats_256 = HashEngine.hash_text(text, "SHA-256")
    expected_256 = hashlib.sha256(text.encode("utf-8")).hexdigest()
    assert digest_256 == expected_256
    assert stats_256["algorithm"] == "SHA-256"
    
    # SHA-512
    digest_512, stats_512 = HashEngine.hash_text(text, "SHA-512")
    expected_512 = hashlib.sha512(text.encode("utf-8")).hexdigest()
    assert digest_512 == expected_512
    assert stats_512["algorithm"] == "SHA-512"

def test_file_hashing(tmp_path):
    temp_file = tmp_path / "data.bin"
    file_data = b"Some random byte data for hashing purposes." * 100
    temp_file.write_bytes(file_data)
    
    digest, stats = HashEngine.hash_file(str(temp_file), "SHA-256")
    expected = hashlib.sha256(file_data).hexdigest()
    assert digest == expected
    assert stats["input_bytes"] == len(file_data)

def test_export_hash(tmp_path):
    report_file = tmp_path / "hash_export.txt"
    hash_val = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    
    HashEngine.export_hash(hash_val, str(report_file), "Test File Baseline")
    assert os.path.exists(report_file)
    
    content = report_file.read_text(encoding="utf-8")
    assert hash_val in content
    assert "Test File Baseline" in content
