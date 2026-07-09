import time
import hashlib
from typing import Tuple, Dict, Any
from cryptoshield.logger import log_event
from cryptoshield.config import increment_stat

class HashEngine:
    @staticmethod
    def hash_text(text: str, algorithm: str) -> Tuple[str, Dict[str, Any]]:
        """
        Hashes text using SHA-256 or SHA-512.
        """
        if algorithm not in ("SHA-256", "SHA-512"):
            raise ValueError("Supported hashing algorithms: 'SHA-256', 'SHA-512'")
            
        start_time = time.perf_counter()
        data = text.encode("utf-8")
        
        if algorithm == "SHA-256":
            hasher = hashlib.sha256()
        else:
            hasher = hashlib.sha512()
            
        hasher.update(data)
        digest = hasher.hexdigest()
        
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        stats = {
            "algorithm": algorithm,
            "time_ms": elapsed_ms,
            "input_bytes": len(data)
        }
        
        increment_stat("hashes_created")
        log_event(f"Hashed text using {algorithm} in {elapsed_ms:.3f}ms")
        return digest, stats

    @staticmethod
    def hash_file(file_path: str, algorithm: str, chunk_size: int = 65536) -> Tuple[str, Dict[str, Any]]:
        """
        Hashes a file in chunks to optimize memory usage for large files.
        """
        if algorithm not in ("SHA-256", "SHA-512"):
            raise ValueError("Supported hashing algorithms: 'SHA-256', 'SHA-512'")
            
        start_time = time.perf_counter()
        
        if algorithm == "SHA-256":
            hasher = hashlib.sha256()
        else:
            hasher = hashlib.sha512()
            
        total_size = 0
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)
                total_size += len(chunk)
                
        digest = hasher.hexdigest()
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        
        stats = {
            "algorithm": algorithm,
            "time_ms": elapsed_ms,
            "input_bytes": total_size
        }
        
        increment_stat("hashes_created")
        log_event(f"Hashed file '{file_path}' ({total_size} bytes) using {algorithm} in {elapsed_ms:.3f}ms")
        return digest, stats

    @staticmethod
    def export_hash(hash_val: str, output_path: str, source_info: str) -> None:
        """Exports a generated hash to a text file."""
        try:
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(f"CryptoShield Pro - Hash Export Report\n")
                f.write(f"====================================\n")
                f.write(f"Source: {source_info}\n")
                f.write(f"Hash: {hash_val}\n")
                f.write(f"Timestamp: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            log_event(f"Exported hash to '{output_path}'")
        except Exception as e:
            log_event(f"Failed to export hash: {str(e)}", "error")
            raise IOError(f"Failed to export hash: {str(e)}")
