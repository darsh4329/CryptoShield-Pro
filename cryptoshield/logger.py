import logging
from datetime import datetime
from cryptoshield.config import LOGS_DIR

# Audit logger
LOG_FILE = LOGS_DIR / "cryptoshield_audit.log"

# Custom logging formatter that is clean and readable
log_formatter = logging.Formatter(
    "%(asctime)s | [%(levelname)s] | %(message)s", 
    datefmt="%Y-%m-%d %H:%M:%S"
)

# Setup root logger
logger = logging.getLogger("CryptoShield")
logger.setLevel(logging.INFO)

# File handler
file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
file_handler.setFormatter(log_formatter)
logger.addHandler(file_handler)

# Console handler (optional, for debug during IDE execution)
console_handler = logging.StreamHandler()
console_handler.setFormatter(log_formatter)
logger.addHandler(console_handler)

def log_event(message: str, level: str = "info"):
    """Helper to log audit events easily."""
    if level == "info":
        logger.info(message)
    elif level == "warning":
        logger.warning(message)
    elif level == "error":
        logger.error(message)
    elif level == "critical":
        logger.critical(message)

def get_recent_logs(limit: int = 15) -> list[str]:
    """Retrieves the last N lines of audit logs for GUI activity display."""
    if not LOG_FILE.exists():
        return []
    try:
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            lines = f.readlines()
            return [line.strip() for line in lines[-limit:]]
    except Exception:
        return ["Error loading audit logs."]
