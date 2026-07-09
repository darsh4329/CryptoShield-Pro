import time
import secrets
from typing import Dict, Any
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA
from Crypto.Signature import pss
from Crypto.Hash import SHA256, SHA512
from cryptoshield.logger import log_event

class CryptoBenchmark:
    @staticmethod
    def benchmark_aes() -> Dict[str, float]:
        """Benchmarks AES-128 and AES-256 GCM throughput (MB/s)."""
        results = {}
        # 1MB buffer
        buffer_size = 1 * 1024 * 1024
        data = secrets.token_bytes(buffer_size)
        
        for key_size in (128, 256):
            key = secrets.token_bytes(key_size // 8)
            nonce = secrets.token_bytes(12)
            
            # Encrypt benchmark
            t_start = time.perf_counter()
            cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
            ciphertext, tag = cipher.encrypt_and_digest(data)
            t_encrypt = time.perf_counter() - t_start
            
            # Decrypt benchmark
            t_start = time.perf_counter()
            cipher_dec = AES.new(key, AES.MODE_GCM, nonce=nonce)
            _ = cipher_dec.decrypt_and_verify(ciphertext, tag)
            t_decrypt = time.perf_counter() - t_start
            
            # Speed in MB/s
            enc_speed = (buffer_size / (1024 * 1024)) / t_encrypt
            dec_speed = (buffer_size / (1024 * 1024)) / t_decrypt
            
            results[f"AES-{key_size}_encrypt"] = enc_speed
            results[f"AES-{key_size}_decrypt"] = dec_speed
            
        return results

    @staticmethod
    def benchmark_sha() -> Dict[str, float]:
        """Benchmarks SHA-256 and SHA-512 throughput (MB/s)."""
        results = {}
        # 5MB buffer
        buffer_size = 5 * 1024 * 1024
        data = secrets.token_bytes(buffer_size)
        
        # SHA-256
        t_start = time.perf_counter()
        h256 = SHA256.new(data)
        _ = h256.hexdigest()
        t_256 = time.perf_counter() - t_start
        results["SHA-256"] = (buffer_size / (1024 * 1024)) / t_256
        
        # SHA-512
        t_start = time.perf_counter()
        h512 = SHA512.new(data)
        _ = h512.hexdigest()
        t_512 = time.perf_counter() - t_start
        results["SHA-512"] = (buffer_size / (1024 * 1024)) / t_512
        
        return results

    @staticmethod
    def benchmark_rsa() -> Dict[str, float]:
        """Benchmarks RSA-2048 sign and verify rates (operations per second)."""
        results = {}
        # Pre-generate a 2048-bit key for benchmarking signing/verification speed
        # Generating a key pair on-the-fly takes too long and skews pure crypt rate tests.
        t_start = time.perf_counter()
        key = RSA.generate(2048)
        t_gen = time.perf_counter() - t_start
        results["RSA-2048_key_gen_ms"] = t_gen * 1000
        
        # Sign 10 times to average
        msg = b"CryptoShield Benchmark Message"
        h = SHA256.new(msg)
        
        t_start = time.perf_counter()
        for _ in range(10):
            signature = pss.new(key).sign(h)
        t_sign = time.perf_counter() - t_start
        results["RSA-2048_sign_ops_sec"] = 10 / t_sign
        
        t_start = time.perf_counter()
        for _ in range(10):
            verifier = pss.new(key.publickey())
            verifier.verify(h, signature)
        t_verify = time.perf_counter() - t_start
        results["RSA-2048_verify_ops_sec"] = 10 / t_verify
        
        return results

    @classmethod
    def run_all(cls) -> Dict[str, Any]:
        """Runs the entire cryptographic benchmark suite."""
        log_event("Starting cryptographic benchmarks...")
        start = time.perf_counter()
        
        aes_stats = cls.benchmark_aes()
        sha_stats = cls.benchmark_sha()
        rsa_stats = cls.benchmark_rsa()
        
        total_time = time.perf_counter() - start
        log_event(f"Finished cryptographic benchmarks in {total_time:.3f} seconds.")
        
        return {
            "aes": aes_stats,
            "sha": sha_stats,
            "rsa": rsa_stats,
            "total_benchmark_time_sec": total_time
        }
