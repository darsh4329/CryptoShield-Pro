import pytest
import os
from cryptoshield.utils.file_shredder import FileShredder

def test_file_shredder(tmp_path):
    # Create test file
    shred_target = tmp_path / "erase_me.txt"
    content = b"Extremely confidential company data that must be deleted."
    shred_target.write_bytes(content)
    assert os.path.exists(shred_target)
    
    # Shred
    FileShredder.shred_file(str(shred_target), passes=3)
    
    # File should no longer exist
    assert not os.path.exists(shred_target)

def test_file_shredder_non_existent():
    with pytest.raises(FileNotFoundError):
        FileShredder.shred_file("non_existent_file_path_xyz.txt")
