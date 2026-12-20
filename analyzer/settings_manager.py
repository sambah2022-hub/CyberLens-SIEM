import json
import os
import tempfile
import ipaddress

from copy import deepcopy
from threading import RLock

from config import CONFIG_DIR


SETTINGS_FILE = CONFIG_DIR / "settings.json"

LOCK = RLock()


# ============================================================
# DEFAULT SYSTEM SETTINGS
# ============================================================

DEFAULT_SETTINGS = {

    # Basic detection rules

    "enable_brute_force": True,
    "enable_blacklist": True,
    "enable_suspicious_keywords": True,

    # Advanced detection rules

    "enable_password_spraying": True,
    "enable_suspicious_login": True,
    "enable_account_creation": True,
    "enable_credential_dumping": True,
    "enable_powershell_detection": True,

    # Brute force configuration

    "brute_force_threshold": 5,
    "brute_force_window": 10,
    "brute_force_score": 90,

    # Password spraying configuration

    "password_spray_threshold": 5,
    "password_spray_window": 10,
    "password_spray_score": 85,

    # Suspicious login configuration

    "suspicious_login_threshold": 5,
    "suspicious_login_window": 10,
    "suspicious_login_score": 95,

    # Other detection scores

    "blacklist_score": 75,
    "keyword_score": 50,
    "account_creation_score": 75,
    "credential_dumping_score": 90,
    "powershell_score": 70,

    # Severity thresholds

    "medium_threshold": 30,
    "high_threshold": 60,
    "critical_threshold": 80,

    # IP watchlist

    "blacklist": [
        "185.220.101.42",
        "45.155.205.233",
        "10.10.10.66"
    ],

    # Suspicious keywords

    "keywords": [
        "powershell",
        "cmd.exe",
        "wget",
        "curl",
        "netcat",
        "reverse shell",
        "meterpreter",
        "ransomware",
        "keylogger",
        "mimikatz",
        "credential dump",
        "password dump",
        "malware"
    ]

}


BOOLEAN_FIELDS = [

    "enable_brute_force",
    "enable_blacklist",
    "enable_suspicious_keywords",
    "enable_password_spraying",
    "enable_suspicious_login",
    "enable_account_creation",
    "enable_credential_dumping",
    "enable_powershell_detection"

]


NUMERIC_LIMITS = {

    "brute_force_threshold": (2, 1000),
    "brute_force_window": (1, 1440),
    "brute_force_score": (1, 100),

    "password_spray_threshold": (2, 1000),
    "password_spray_window": (1, 1440),
    "password_spray_score": (1, 100),

    "suspicious_login_threshold": (2, 1000),
    "suspicious_login_window": (1, 1440),
    "suspicious_login_score": (1, 100),

    "blacklist_score": (1, 100),
    "keyword_score": (1, 100),
    "account_creation_score": (1, 100),
    "credential_dumping_score": (1, 100),
    "powershell_score": (1, 100),

    "medium_threshold": (1, 98),
    "high_threshold": (2, 99),
    "critical_threshold": (3, 100)

}


# ============================================================
# VALIDATE SETTINGS
# ============================================================

def validate_settings(settings):

    for key in BOOLEAN_FIELDS:

        if type(settings[key]) is not bool:

            raise ValueError(
                f"Invalid value for {key}."
            )

    for key, limits in NUMERIC_LIMITS.items():

        minimum, maximum = limits

        value = settings[key]

        if type(value) is not int:

            raise ValueError(
                f"{key} must be an integer."
            )

        if not minimum <= value <= maximum:

            raise ValueError(
                f"{key} must be between "
                f"{minimum} and {maximum}."
            )

    if not (

        settings["medium_threshold"]
        < settings["high_threshold"]
        < settings["critical_threshold"]

    ):

        raise ValueError(
            "Severity thresholds must be in ascending order."
        )

    # Validate IP watchlist

    if not isinstance(settings["blacklist"], list):

        raise ValueError("Invalid IP watchlist.")

    if len(settings["blacklist"]) > 1000:

        raise ValueError(
            "Maximum 1000 IP watchlist entries."
        )

    normalized_ips = []

    for ip in settings["blacklist"]:

        try:

            normalized_ips.append(

                str(
                    ipaddress.ip_address(ip.strip())
                )

            )

        except (ValueError, AttributeError):

            raise ValueError(
                f"Invalid IP address: {ip}"
            )

    settings["blacklist"] = list(
        dict.fromkeys(normalized_ips)
    )

    # Validate suspicious keywords

    if not isinstance(settings["keywords"], list):

        raise ValueError("Invalid keyword list.")

    if len(settings["keywords"]) > 200:

        raise ValueError(
            "Maximum 200 suspicious keywords."
        )

    normalized_keywords = []

    for keyword in settings["keywords"]:

        if not isinstance(keyword, str):

            raise ValueError("Invalid keyword.")

        keyword = keyword.strip().lower()

        if not keyword:

            continue

        if len(keyword) > 100:

            raise ValueError(
                "Keyword exceeds maximum length."
            )

        normalized_keywords.append(keyword)

    settings["keywords"] = list(
        dict.fromkeys(normalized_keywords)
    )

    return settings


# ============================================================
# LOAD SETTINGS
# ============================================================

def load_settings():

    with LOCK:

        settings = deepcopy(DEFAULT_SETTINGS)

        if SETTINGS_FILE.exists():

            with open(
                SETTINGS_FILE,
                "r",
                encoding="utf-8"
            ) as file:

                stored = json.load(file)

            if not isinstance(stored, dict):

                raise ValueError(
                    "Invalid settings configuration."
                )

            for key in DEFAULT_SETTINGS:

                if key in stored:

                    settings[key] = stored[key]

        return validate_settings(settings)


# ============================================================
# SAVE SETTINGS
# ============================================================

def save_settings(settings):

    settings = validate_settings(
        deepcopy(settings)
    )

    with LOCK:

        temporary_path = None

        try:

            CONFIG_DIR.mkdir(
                parents=True,
                exist_ok=True
            )

            with tempfile.NamedTemporaryFile(

                mode="w",

                encoding="utf-8",

                dir=CONFIG_DIR,

                delete=False

            ) as file:

                temporary_path = file.name

                json.dump(
                    settings,
                    file,
                    indent=4
                )

                file.flush()

                os.fsync(file.fileno())

            os.replace(
                temporary_path,
                SETTINGS_FILE
            )

        finally:

            if (

                temporary_path

                and os.path.exists(temporary_path)

            ):

                os.remove(temporary_path)

    return settings


# ============================================================
# RESTORE DEFAULT SETTINGS
# ============================================================

def reset_settings():

    return save_settings(
        deepcopy(DEFAULT_SETTINGS)
    )