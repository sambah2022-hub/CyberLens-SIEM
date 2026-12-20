# CyberLens SIEM - MITRE ATT&CK Intelligence

TECHNIQUES = {

    "BRUTE_FORCE": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "confidence": "MEDIUM",
        "recommendations": [
            "Review failed authentication events.",
            "Check whether the source IP is recognised.",
            "Review targeted user accounts.",
            "Consider authentication rate limiting.",
            "Enforce multi-factor authentication."
        ]
    },

    "PASSWORD_SPRAYING": {
        "technique_id": "T1110.003",
        "technique_name": "Password Spraying",
        "tactic": "Credential Access",
        "confidence": "MEDIUM",
        "recommendations": [
            "Identify all targeted accounts.",
            "Review authentication activity.",
            "Check for subsequent successful logins.",
            "Review account protection policies.",
            "Investigate the originating IP address."
        ]
    },

    "SUSPICIOUS_LOGIN": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Multiple tactics",
        "confidence": "MEDIUM",
        "recommendations": [
            "Verify the successful login with the account owner.",
            "Review subsequent account activity.",
            "Investigate active sessions.",
            "Reset compromised credentials if confirmed.",
            "Review multi-factor authentication settings."
        ]
    },

    "PRIVILEGE_ESCALATION": {
        "technique_id": "T1548",
        "technique_name": "Abuse Elevation Control Mechanism",
        "tactic": "Privilege Escalation",
        "confidence": "LOW",
        "recommendations": [
            "Review privileged command execution.",
            "Verify whether the activity was authorised.",
            "Review sudo permissions.",
            "Investigate related authentication events."
        ]
    },

    "CREDENTIAL_DUMPING": {
        "technique_id": "T1003",
        "technique_name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "confidence": "LOW",
        "recommendations": [
            "Review the original security evidence.",
            "Investigate related processes.",
            "Check for unauthorised credential access.",
            "Follow incident response procedures if confirmed."
        ]
    },

    "ACCOUNT_CREATION": {
        "technique_id": "T1136",
        "technique_name": "Create Account",
        "tactic": "Persistence",
        "confidence": "LOW",
        "recommendations": [
            "Verify account creation authorisation.",
            "Review the privileges of the new account.",
            "Investigate the account creator.",
            "Disable unauthorised accounts if confirmed."
        ]
    },

    "SUSPICIOUS_POWERSHELL": {
        "technique_id": "T1059.001",
        "technique_name": "PowerShell",
        "tactic": "Execution",
        "confidence": "LOW",
        "recommendations": [
            "Review PowerShell execution logs.",
            "Inspect the command context.",
            "Verify whether execution was authorised."
        ]
    },

    "SUSPICIOUS_SHELL": {
        "technique_id": "T1059.004",
        "technique_name": "Unix Shell",
        "tactic": "Execution",
        "confidence": "LOW",
        "recommendations": [
            "Review shell command activity.",
            "Identify the responsible user.",
            "Investigate related processes and sessions."
        ]
    },

    "BLACKLISTED_IP": {
        "technique_id": None,
        "technique_name": "IP Watchlist Match",
        "tactic": "Indicator-based Detection",
        "confidence": "LOW",
        "recommendations": [
            "Validate the IP watchlist entry.",
            "Review related network activity.",
            "Check whether the connection was authorised.",
            "Apply network restrictions if justified."
        ]
    },

    "SUSPICIOUS_COMMAND": {
        "technique_id": None,
        "technique_name": "Suspicious Keyword Match",
        "tactic": "Unclassified",
        "confidence": "LOW",
        "recommendations": [
            "Review the original command.",
            "Identify the responsible account.",
            "Determine whether the activity is legitimate."
        ]
    }
}


def get_mitre_information(alert_type):

    information = TECHNIQUES.get(alert_type)

    if information is None:

        return {
            "technique_id": None,
            "technique_name": "Unclassified Activity",
            "tactic": "Unknown",
            "confidence": "LOW",
            "reference": None,
            "recommendations": [
                "Review the original security evidence."
            ]
        }

    result = dict(information)

    technique_id = result["technique_id"]

    result["reference"] = (
        "https://attack.mitre.org/techniques/"
        + technique_id.replace(".", "/")
        + "/"
        if technique_id else None
    )

    return result