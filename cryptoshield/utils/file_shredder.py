import os
import secrets
from pathlib import Path
from cryptoshield.logger import log_event

class FileShredder:
    @staticmethod
    def shred_file(file_path: str, passes: int = 3) -> None:
        """
        Securely shreds a file by overwriting it multiple times, truncating it, and then removing it.
        
        Passes:
        Pass 1: Overwrite with all zeros (0x00)
        Pass 2: Overwrite with all ones (0xFF)
        Pass 3: Overwrite with random bytes
        """
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: '{file_path}'")
        if not path.is_file():
            raise ValueError(f"Not a file: '{file_path}'")
            
        file_size = path.stat().st_size
        
        try:
            # We open the file in read-write binary mode
            with open(path, "r+b") as f:
                for pass_idx in range(1, passes + 1):
                    f.seek(0)
                    
                    if pass_idx == 1:
                        # Pass 1: Zeroes
                        buffer = b"\x00" * min(file_size, 65536)
                    elif pass_idx == 2:
                        # Pass 2: Ones
                        buffer = b"\xff" * min(file_size, 65536)
                    else:
                        # Pass 3: Secure random bytes
                        buffer = secrets.token_bytes(min(file_size, 65536))
                        
                    # Write in chunks to handle larger files without high memory usage
                    written = 0
                    while written < file_size:
                        to_write = min(len(buffer), file_size - written)
                        # For random bytes, generate new ones for each chunk
                        if pass_idx > 2:
                            f.write(secrets.token_bytes(to_write))
                        else:
                            f.write(buffer[:to_write])
                        written += to_write
                        
                    # Flush OS file buffers to ensure write happens on physical medium
                    f.flush()
                    os.fsync(f.fileno())
                    
            # Truncate file to 0 bytes to destroy metadata/structure info
            with open(path, "w") as f:
                f.truncate(0)
                
            # Rename file to random string to hide original file name history in filesystem
            shredded_name = path.parent / f"shredded_{secrets.token_hex(8)}"
            os.rename(path, shredded_name)
            
            # Remove file
            os.remove(shredded_name)
            
            log_event(f"Securely shredded file '{file_path}' using {passes} passes.")
        except Exception as e:
            log_event(f"Shredding failed for '{file_path}': {str(e)}", "error")
            raise IOError(f"Secure deletion failed: {str(e)}")
