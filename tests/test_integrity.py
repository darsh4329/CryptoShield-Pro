import pytest
import os
import json
from cryptoshield.crypto.integrity import IntegrityChecker

def test_directory_integrity_checker(tmp_path):
    # Setup test directory structure
    monitor_dir = tmp_path / "monitor"
    monitor_dir.mkdir()
    
    file_a = monitor_dir / "file_a.txt"
    file_b = monitor_dir / "file_b.txt"
    file_a.write_text("Hello A", encoding="utf-8")
    file_b.write_text("Hello B", encoding="utf-8")
    
    # 1. Generate Baseline
    baseline = IntegrityChecker.generate_baseline(str(monitor_dir))
    assert "file_a.txt" in baseline
    assert "file_b.txt" in baseline
    
    # Save & Load
    baseline_file = tmp_path / "snapshot.baseline.json"
    IntegrityChecker.save_baseline(baseline, str(baseline_file))
    assert os.path.exists(baseline_file)
    
    loaded_baseline = IntegrityChecker.load_baseline(str(baseline_file))
    assert loaded_baseline == baseline
    
    # 2. Verify - Unmodified
    results_ok, is_tampered_ok = IntegrityChecker.verify_directory(str(monitor_dir), loaded_baseline)
    assert is_tampered_ok is False
    assert len(results_ok["matching"]) == 2
    assert len(results_ok["modified"]) == 0
    assert len(results_ok["deleted"]) == 0
    assert len(results_ok["untracked"]) == 0
    
    # 3. Verify - Modification (Modify file_a)
    file_a.write_text("Hello A modified", encoding="utf-8")
    results_mod, is_tampered_mod = IntegrityChecker.verify_directory(str(monitor_dir), loaded_baseline)
    assert is_tampered_mod is True
    assert len(results_mod["modified"]) == 1
    assert results_mod["modified"][0]["path"] == "file_a.txt"
    
    # Restore file_a
    file_a.write_text("Hello A", encoding="utf-8")
    
    # 4. Verify - Deletion (Delete file_b)
    os.remove(file_b)
    results_del, is_tampered_del = IntegrityChecker.verify_directory(str(monitor_dir), loaded_baseline)
    assert is_tampered_del is True
    assert "file_b.txt" in results_del["deleted"]
    
    # Re-create file_b
    file_b.write_text("Hello B", encoding="utf-8")
    
    # 5. Verify - Untracked (Add file_c)
    file_c = monitor_dir / "file_c.txt"
    file_c.write_text("Hello C", encoding="utf-8")
    results_add, is_tampered_add = IntegrityChecker.verify_directory(str(monitor_dir), loaded_baseline)
    # Untracked files are reported, but might not represent "tampering" (deletion/modification)
    # Our verify_directory sets is_tampered if modified or deleted. Let's check
    assert "file_c.txt" in results_add["untracked"]
