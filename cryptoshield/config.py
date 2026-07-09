import os
import json
from pathlib import Path

# Base directories
BASE_DIR = Path(__file__).resolve().parent.parent
USER_DATA_DIR = BASE_DIR / "user_data"
LOGS_DIR = BASE_DIR / "logs"

# Ensure directories exist
USER_DATA_DIR.mkdir(exist_ok=True)
LOGS_DIR.mkdir(exist_ok=True)

# File paths
STATS_FILE = USER_DATA_DIR / "stats.json"
VAULT_DB_FILE = USER_DATA_DIR / "vault.db"
SETTINGS_FILE = USER_DATA_DIR / "settings.json"

DEFAULT_SETTINGS = {
    "theme": "cyborg",  # Default dark theme for ttkbootstrap
    "language": "en",
    "font_size": 10,
    "shred_passes": 3
}

def load_settings() -> dict:
    if SETTINGS_FILE.exists():
        try:
            with open(SETTINGS_FILE, "r") as f:
                return {**DEFAULT_SETTINGS, **json.load(f)}
        except Exception:
            return DEFAULT_SETTINGS.copy()
    return DEFAULT_SETTINGS.copy()

def save_settings(settings: dict):
    try:
        with open(SETTINGS_FILE, "w") as f:
            json.dump(settings, f, indent=4)
    except Exception:
        pass

def load_stats() -> dict:
    default_stats = {
        "encrypted_files": 0,
        "decrypted_files": 0,
        "key_pairs_generated": 0,
        "hashes_created": 0,
        "integrity_checks": 0
    }
    if STATS_FILE.exists():
        try:
            with open(STATS_FILE, "r") as f:
                return {**default_stats, **json.load(f)}
        except Exception:
            return default_stats
    return default_stats

def save_stats(stats: dict):
    try:
        with open(STATS_FILE, "w") as f:
            json.dump(stats, f, indent=4)
    except Exception:
        pass

def increment_stat(key: str):
    stats = load_stats()
    if key in stats:
        stats[key] += 1
        save_stats(stats)
