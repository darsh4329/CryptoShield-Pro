import os
import json
from pathlib import Path
from typing import Dict, Any, Tuple
from cryptoshield.crypto.hashing import HashEngine
from cryptoshield.logger import log_event
from cryptoshield.config import increment_stat

class IntegrityChecker:
    @staticmethod
    def generate_baseline(directory_path: str) -> Dict[str, str]:
        """
        Scans a directory recursively and generates SHA-256 hashes for all files.
        Returns:
            Dict mapping relative file paths to their SHA-256 digests.
        """
        base_path = Path(directory_path)
        if not base_path.is_dir():
            raise ValueError(f"'{directory_path}' is not a valid directory.")
            
        baseline = {}
        # Recurse through all files
        for root, _, files in os.walk(base_path):
            for file in files:
                file_abs = Path(root) / file
                # Skip baseline JSON file if stored inside the same folder to prevent circular modifications
                if file.endswith(".baseline.json"):
                    continue
                try:
                    rel_path = file_abs.relative_to(base_path).as_posix()
                    digest, _ = HashEngine.hash_file(str(file_abs), "SHA-256")
                    baseline[rel_path] = digest
                except Exception as e:
                    # Log but continue scanning other files
                    log_event(f"Failed to scan file '{file_abs}' for baseline: {str(e)}", "warning")
                    
        log_event(f"Generated integrity baseline for '{directory_path}' with {len(baseline)} files.")
        return baseline

    @staticmethod
    def save_baseline(baseline: Dict[str, str], output_path: str) -> None:
        """Saves a baseline dict to a JSON file."""
        try:
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(baseline, f, indent=4)
            log_event(f"Saved integrity baseline snapshot to '{output_path}'")
        except Exception as e:
            log_event(f"Failed to save baseline: {str(e)}", "error")
            raise IOError(f"Failed to save baseline snapshot: {str(e)}")

    @staticmethod
    def load_baseline(baseline_path: str) -> Dict[str, str]:
        """Loads a baseline dict from a JSON file."""
        try:
            with open(baseline_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            log_event(f"Failed to load baseline from '{baseline_path}': {str(e)}", "error")
            raise IOError(f"Failed to load baseline snapshot: {str(e)}")

    @staticmethod
    def verify_directory(
        directory_path: str,
        baseline: Dict[str, str]
    ) -> Tuple[Dict[str, Any], bool]:
        """
        Verifies directory files against the loaded baseline.
        Returns:
            Tuple: (results_dict, altered_flag)
            where results_dict contains lists of:
              - 'matching': file paths that are unchanged
              - 'modified': dicts showing rel_path, baseline_hash, current_hash
              - 'deleted': file paths that were in baseline but are now missing
              - 'untracked': new files not present in the baseline
        """
        increment_stat("integrity_checks")
        base_path = Path(directory_path)
        if not base_path.is_dir():
            raise ValueError(f"'{directory_path}' is not a valid directory.")
            
        results = {
            "matching": [],
            "modified": [],
            "deleted": [],
            "untracked": []
        }
        
        # Scan current directory structure
        current_files = set()
        for root, _, files in os.walk(base_path):
            for file in files:
                file_abs = Path(root) / file
                if file.endswith(".baseline.json"):
                    continue
                try:
                    rel_path = file_abs.relative_to(base_path).as_posix()
                    current_files.add(rel_path)
                    
                    digest, _ = HashEngine.hash_file(str(file_abs), "SHA-256")
                    
                    if rel_path in baseline:
                        original_hash = baseline[rel_path]
                        if original_hash == digest:
                            results["matching"].append(rel_path)
                        else:
                            results["modified"].append({
                                "path": rel_path,
                                "original": original_hash,
                                "current": digest
                            })
                    else:
                        results["untracked"].append(rel_path)
                except Exception as e:
                    log_event(f"Failed to check file integrity for '{file_abs}': {str(e)}", "warning")
                    
        # Find deleted files (in baseline but not found in current run)
        for rel_path in baseline:
            if rel_path not in current_files:
                results["deleted"].append(rel_path)
                
        is_tampered = len(results["modified"]) > 0 or len(results["deleted"]) > 0
        if is_tampered:
            log_event(
                f"Integrity check failed: Directory '{directory_path}' modified! "
                f"({len(results['modified'])} modified, {len(results['deleted'])} deleted)", 
                "critical"
            )
        else:
            log_event(f"Integrity check passed for directory '{directory_path}'. All files match baseline.")
            
        return results, is_tampered
