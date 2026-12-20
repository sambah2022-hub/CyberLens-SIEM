from collections import defaultdict
from datetime import timedelta

from analyzer.settings_manager import load_settings

from analyzer.risk_score import (
    calculate_event_risk,
    risk_level,
)

from analyzer.correlation import correlate_events

from analyzer.fingerprint import alert_fingerprint

from analyzer.web_detector import detect_web_threats


# ============================================================
# CREATE SECURITY ALERT
# ============================================================

def create_alert(
    alert_type,
    title,
    description,
    event,
    score,
    evidence=None,
    settings=None
):

    return {

        "alert_type": alert_type,

        "severity": risk_level(score, settings),

        "title": title,

        "description": description,

        "source_ip": event.get("source_ip"),

        "username": event.get("username"),

        "risk_score": score,

        "status": "OPEN",

        "evidence": evidence,

    }


# ============================================================
# BLACKLISTED IP DETECTION
# ============================================================

def detect_blacklisted_ips(
    events,
    blacklist,
    settings=None
):

    settings = settings or load_settings()

    grouped = defaultdict(list)

    alerts = []

    score = settings["blacklist_score"]

    for event in events:

        ip = event.get("source_ip")

        if ip and ip in blacklist:

            grouped[ip].append(event)

            event["risk_score"] = max(
                event["risk_score"],
                score
            )

    for ip, matches in grouped.items():

        alerts.append(
            create_alert(
                "BLACKLISTED_IP",
                "Blacklisted IP Detected",

                f"{len(matches)} events associated "
                f"with blacklisted IP {ip}.",

                matches[-1],

                score,

                "\n".join(
                    str(event.get("raw_log") or "")
                    for event in matches
                ),

                settings
            )
        )

    return alerts


# ============================================================
# SUSPICIOUS KEYWORD DETECTION
# ============================================================

def detect_suspicious_keywords(
    events,
    settings=None
):

    settings = settings or load_settings()

    alerts = []

    score = settings["keyword_score"]

    for event in events:

        message = (
            event.get("message") or ""
        ).lower()

        matches = [

            keyword

            for keyword in settings["keywords"]

            if keyword in message

        ]

        if not matches:

            continue

        event["risk_score"] = max(
            event["risk_score"],
            score
        )

        alerts.append(
            create_alert(
                "SUSPICIOUS_COMMAND",

                "Suspicious Activity Detected",

                "Configured suspicious keywords "
                "were detected in a security event.",

                event,

                score,

                "Matched keywords: "
                + ", ".join(matches)
                + "\n\nOriginal log:\n"
                + str(event.get("raw_log") or ""),

                settings
            )
        )

    return alerts


# ============================================================
# BRUTE FORCE DETECTION
# ============================================================

def detect_brute_force(
    events,
    settings=None
):

    settings = settings or load_settings()

    alerts = []

    failed_attempts = defaultdict(list)

    threshold = settings["brute_force_threshold"]

    window = timedelta(
        minutes=settings["brute_force_window"]
    )

    score = settings["brute_force_score"]

    for event in events:

        if event.get("timestamp_inferred"):

            continue

        if event.get("event_type") != "FAILED_LOGIN":

            continue

        ip = event.get("source_ip")

        if ip:

            failed_attempts[
                (event.get("source"), ip)
            ].append(event)

    for (source, ip), attempts in failed_attempts.items():

        attempts.sort(
            key=lambda event: event["timestamp"]
        )

        left = 0

        right = 0

        while right < len(attempts):

            while (

                attempts[right]["timestamp"]
                - attempts[left]["timestamp"]
                > window

            ):

                left += 1

            count = right - left + 1

            if count < threshold:

                right += 1

                continue

            end = right + 1

            while (

                end < len(attempts)

                and attempts[end]["timestamp"]
                - attempts[left]["timestamp"]
                <= window

            ):

                end += 1

            matched = attempts[left:end]

            usernames = sorted({

                event["username"]

                for event in matched

                if event.get("username")

            })

            representative = dict(
                matched[-1]
            )

            if usernames:

                representative["username"] = (
                    ", ".join(usernames)[:150]
                )

            for event in matched:

                event["risk_score"] = max(
                    event["risk_score"],
                    score
                )

            alerts.append(
                create_alert(
                    "BRUTE_FORCE",

                    "Possible Brute Force Attack",

                    f"{len(matched)} failed login "
                    f"attempts detected from {ip} "
                    f"within "
                    f"{settings['brute_force_window']} minutes.",

                    representative,

                    score,

                    "\n".join(
                        str(event.get("raw_log") or "")
                        for event in matched
                    ),

                    settings
                )
            )

            left = end

            right = end

    return alerts


# ============================================================
# ADVANCED SECURITY INDICATORS
# ============================================================

def detect_advanced_indicators(
    events,
    settings
):

    alerts = []

    for event in events:

        message = (
            event.get("message") or ""
        ).lower()

        detections = []

        # Account creation

        if (

            settings["enable_account_creation"]

            and event.get("event_type")
            == "ACCOUNT_CREATED"

        ):

            detections.append((

                "ACCOUNT_CREATION",

                "Account Creation Requires Review",

                "A new user account was recorded.",

                settings["account_creation_score"]

            ))

        # Credential dumping indicators

        if settings["enable_credential_dumping"]:

            indicators = [

                "mimikatz",

                "credential dump",

                "password dump",

            ]

            if any(

                indicator in message

                for indicator in indicators

            ):

                detections.append((

                    "CREDENTIAL_DUMPING",

                    "Potential Credential Dumping Indicator",

                    "A credential dumping-related "
                    "keyword was identified.",

                    settings["credential_dumping_score"]

                ))

        # Suspicious PowerShell indicators

        if settings["enable_powershell_detection"]:

            if "powershell" in message and any(

                indicator in message

                for indicator in [

                    "-encodedcommand",

                    "-enc ",

                    "executionpolicy bypass",

                ]

            ):

                detections.append((

                    "SUSPICIOUS_POWERSHELL",

                    "Suspicious PowerShell Indicator",

                    "PowerShell activity requiring "
                    "analyst review was identified.",

                    settings["powershell_score"]

                ))

        for (
            alert_type,
            title,
            description,
            score
        ) in detections:

            event["risk_score"] = max(
                event["risk_score"],
                score
            )

            alerts.append(
                create_alert(

                    alert_type,

                    title,

                    description,

                    event,

                    score,

                    event.get("raw_log"),

                    settings

                )
            )

    return alerts


# ============================================================
# REMOVE DUPLICATE ALERTS
# ============================================================

def remove_duplicate_alerts(alerts):

    unique_alerts = []

    seen = set()

    for alert in alerts:

        fingerprint = alert_fingerprint(alert)

        if fingerprint in seen:

            continue

        seen.add(fingerprint)

        unique_alerts.append(alert)

    return unique_alerts


# ============================================================
# MAIN DETECTION ENGINE
# ============================================================

def analyze_events(events):

    settings = load_settings()

    alerts = []

    # Calculate initial risk scores

    for event in events:

        event["risk_score"] = calculate_event_risk(
            event,
            settings
        )

    # Blacklisted IP detection

    if settings["enable_blacklist"]:

        alerts.extend(
            detect_blacklisted_ips(
                events,
                set(settings["blacklist"]),
                settings
            )
        )

    # Suspicious keyword detection

    if settings["enable_suspicious_keywords"]:

        alerts.extend(
            detect_suspicious_keywords(
                events,
                settings
            )
        )

    # Brute force detection

    if settings["enable_brute_force"]:

        alerts.extend(
            detect_brute_force(
                events,
                settings
            )
        )

    # Existing event correlation

    alerts.extend(
        correlate_events(
            events,
            settings
        )
    )

    # Advanced system threat indicators

    alerts.extend(
        detect_advanced_indicators(
            events,
            settings
        )
    )

    # Advanced web threat detection

    alerts.extend(
        detect_web_threats(
            events,
            settings,
            create_alert
        )
    )

    # Remove duplicate alerts

    alerts = remove_duplicate_alerts(
        alerts
    )

    return events, alerts