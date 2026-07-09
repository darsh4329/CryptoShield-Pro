import pytest
from cryptoshield.crypto.rsa import RSAEngine

def test_rsa_keypair_generation():
    # Only test 2048 to keep tests running quickly
    priv, pub, stats = RSAEngine.generate_key_pair(2048)
    assert "-----BEGIN RSA PRIVATE KEY-----" in priv
    assert "-----BEGIN PUBLIC KEY-----" in pub
    assert stats["key_size"] == 2048

def test_rsa_key_details_and_fingerprints():
    priv, pub, _ = RSAEngine.generate_key_pair(2048)
    
    details_pub = RSAEngine.get_key_details(pub)
    assert details_pub["type"] == "Public"
    assert details_pub["bit_size"] == 2048
    assert len(details_pub["fingerprint_sha256"].split(":")) == 32
    assert len(details_pub["fingerprint_md5"].split(":")) == 16
    
    details_priv = RSAEngine.get_key_details(priv)
    assert details_priv["type"] == "Private"

def test_rsa_encryption_decryption():
    priv, pub, _ = RSAEngine.generate_key_pair(2048)
    msg = "Alice meets Bob at noon."
    
    # Encrypt
    ciphertext, stats_enc = RSAEngine.encrypt_message_b64(msg, pub)
    assert len(ciphertext) > 0
    assert stats_enc["plaintext_bytes"] == len(msg.encode("utf-8"))
    
    # Decrypt
    decrypted, stats_dec = RSAEngine.decrypt_message_b64(ciphertext, priv)
    assert decrypted == msg
    assert stats_dec["plaintext_bytes"] == len(msg.encode("utf-8"))

def test_rsa_encryption_message_too_long():
    priv, pub, _ = RSAEngine.generate_key_pair(2048)
    # Max size for RSA-2048 with OAEP SHA-256 is 190 bytes (256 - 2*32 - 2)
    long_msg = "A" * 200
    with pytest.raises(ValueError, match="Message too long"):
        RSAEngine.encrypt_message_b64(long_msg, pub)
