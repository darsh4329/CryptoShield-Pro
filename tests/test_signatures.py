import pytest
from cryptoshield.crypto.rsa import RSAEngine
from cryptoshield.crypto.signatures import SignatureEngine

def test_text_signatures():
    priv, pub, _ = RSAEngine.generate_key_pair(2048)
    text = "Important document contents about project allocations."
    
    # Sign
    sig, stats_sign = SignatureEngine.sign_text(text, priv)
    assert len(sig) > 0
    assert stats_sign["key_size"] == 2048
    
    # Verify Pass
    verified, stats_ver = SignatureEngine.verify_text(text, sig, pub)
    assert verified is True
    
    # Verify Fail (tampered text)
    tampered_text = text + "."
    verified_tampered, _ = SignatureEngine.verify_text(tampered_text, sig, pub)
    assert verified_tampered is False
    
    # Verify Fail (wrong key)
    _, wrong_pub, _ = RSAEngine.generate_key_pair(2048)
    verified_wrong_key, _ = SignatureEngine.verify_text(text, sig, wrong_pub)
    assert verified_wrong_key is False

def test_file_signatures(tmp_path):
    priv, pub, _ = RSAEngine.generate_key_pair(2048)
    temp_file = tmp_path / "contract.pdf"
    content = b"Contract details: payment on delivery."
    temp_file.write_bytes(content)
    
    # Sign File
    sig, stats_sign = SignatureEngine.sign_file(str(temp_file), priv)
    assert len(sig) > 0
    
    # Verify File Pass
    verified, stats_ver = SignatureEngine.verify_file(str(temp_file), sig, pub)
    assert verified is True
    
    # Tamper File
    temp_file.write_bytes(content + b"\x00")
    verified_tampered, _ = SignatureEngine.verify_file(str(temp_file), sig, pub)
    assert verified_tampered is False
