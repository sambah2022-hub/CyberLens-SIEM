import os
import secrets
from pathlib import Path


# ============================================================
# CyberLens SIEM - Application Configuration
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

# Application
APP_NAME = "CyberLens SIEM"
APP_VERSION = "1.0.0"
DEBUG = os.environ.get("CYBERLENS_DEBUG", "false").lower() == "true"

# Security

SECRET_KEY = os.environ.get("CYBERLENS_SECRET_KEY") or secrets.token_hex(32)

# Database
DATABASE_DIR = BASE_DIR / "instance"
DATABASE_DIR.mkdir(parents=True, exist_ok=True)

DATABASE_PATH = DATABASE_DIR / "cyberlens.db"

SQLALCHEMY_DATABASE_URI = f"sqlite:///{DATABASE_PATH}"
SQLALCHEMY_TRACK_MODIFICATIONS = False

# File directories
UPLOAD_DIR = BASE_DIR / "uploads"
LOG_DIR = BASE_DIR / "logs"
REPORT_DIR = BASE_DIR / "reports"
CONFIG_DIR = BASE_DIR / "config"

for directory in [
    UPLOAD_DIR,
    LOG_DIR,
    REPORT_DIR,
    CONFIG_DIR,
]:
    directory.mkdir(parents=True, exist_ok=True)

# File upload settings
MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50 MB

ALLOWED_LOG_EXTENSIONS = {
    ".log",
    ".txt",
    ".csv",
    ".json",
    ".evtx",
}

# Threat detection settings
BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW_MINUTES = 10

SUSPICIOUS_ERROR_THRESHOLD = 10

# Risk scoring
RISK_SCORE_LOW = 30
RISK_SCORE_MEDIUM = 60
RISK_SCORE_HIGH = 80

# Dashboard
RECENT_EVENTS_LIMIT = 10
RECENT_ALERTS_LIMIT = 10
TOP_IP_LIMIT = 10
TOP_USER_LIMIT = 10

# Pagination
LOGS_PER_PAGE = 25
ALERTS_PER_PAGE = 25

# Application timezone
TIMEZONE = "Asia/Kolkata"