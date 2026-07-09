import pytest
import os
import base64
from cryptoshield.crypto.aes import AESEngine

def test_aes_key_generation():
    for size in (128, 192, 256):
        key = AESEngine.generate_key(size)
        assert len(key) == size // 8

    with pytest.raises(ValueError):
        AESEngine.generate_key(512)

def test_aes_text_encryption_decryption():
    key = AESEngine.generate_key(256)
    plaintext = "Sensitive Cybersecurity Payload 123!"
    
    # Encrypt
    ciphertext, stats = AESEngine.encrypt_text(plaintext, key)
    assert isinstance(ciphertext, str)
    assert stats["key_size"] == 256
    assert stats["plaintext_bytes"] == len(plaintext)
    
    # Decrypt
    decrypted, stats_dec = AESEngine.decrypt_text(ciphertext, key)
    assert decrypted == plaintext
    assert stats_dec["ciphertext_bytes"] > len(plaintext)

    # Decrypt with wrong key
    wrong_key = AESEngine.generate_key(256)
    with pytest.raises(ValueError, match="Decryption failed"):
        AESEngine.decrypt_text(ciphertext, wrong_key)

def test_aes_file_encryption_decryption(tmp_path):
    key = AESEngine.generate_key(128)
    
    # Create a temporary file
    src_file = tmp_path / "secret.txt"
    dst_file = tmp_path / "secret.txt.enc"
    dec_file = tmp_path / "secret_restored.txt"
    
    file_content = b"Top secret database records go here."
    src_file.write_bytes(file_content)
    
    # Encrypt file
    stats_enc = AESEngine.encrypt_file(str(src_file), str(dst_file), key)
    assert os.path.exists(dst_file)
    assert stats_enc["input_size"] == len(file_content)
    
    # Decrypt file
    stats_dec = AESEngine.decrypt_file(str(dst_file), str(dec_file), key)
    assert os.path.exists(dec_file)
    assert dec_file.read_bytes() == file_content
    assert stats_dec["output_size"] == len(file_content)
