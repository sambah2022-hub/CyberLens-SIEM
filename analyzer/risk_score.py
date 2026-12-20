from analyzer.settings_manager import load_settings


# ============================================================
# CALCULATE EVENT RISK SCORE
# ============================================================

def calculate_event_risk(
    event,
    settings=None
):

    if settings is None:

        settings = load_settings()

    score = 0

    event_type = event.get(
        "event_type",
        ""
    )

    message = (
        event.get("message") or ""
    ).lower()

    # --------------------------------------------------------
    # Authentication Risk
    # --------------------------------------------------------

    if event_type == "FAILED_LOGIN":

        score += 25

    elif event_type == "SUCCESSFUL_LOGIN":

        score += 5

    elif event_type == "SUDO_ACTIVITY":

        score += 10

    # --------------------------------------------------------
    # Web Security Risk
    # --------------------------------------------------------

    if event.get("source") == "Web Access (Apache/Nginx)":

        web_risk_scores = {

            "HTTP_UNAUTHORIZED": 20,

            "HTTP_FORBIDDEN": 20,

            "HTTP_NOT_FOUND": 5,

            "HTTP_CLIENT_ERROR": 10,

            "HTTP_SERVER_ERROR": 10,

        }

        score = max(

            score,

            web_risk_scores.get(
                event_type,
                0
            )

        )

    # --------------------------------------------------------
    # Suspicious Keyword Risk
    # --------------------------------------------------------

    if settings["enable_suspicious_keywords"]:

        matches = [

            keyword

            for keyword in settings["keywords"]

            if keyword in message

        ]

        if matches:

            score = max(

                score,

                settings["keyword_score"]

            )

    # --------------------------------------------------------
    # Invalid User Attempts
    # --------------------------------------------------------

    if (

        "invalid user" in message

        and not event_type.startswith("HTTP_")

    ):

        score += 15

    # --------------------------------------------------------
    # Privileged Account Activity
    # --------------------------------------------------------

    if (

        "root" in message

        and not event_type.startswith("HTTP_")

    ):

        score += 10

    # --------------------------------------------------------
    # Blacklisted IP Risk
    # --------------------------------------------------------

    if settings["enable_blacklist"]:

        if event.get("source_ip") in settings["blacklist"]:

            score = max(

                score,

                settings["blacklist_score"]

            )

    return min(score, 100)


# ============================================================
# CLASSIFY RISK SEVERITY
# ============================================================

def risk_level(
    score,
    settings=None
):

    if settings is None:

        settings = load_settings()

    if score >= settings["critical_threshold"]:

        return "CRITICAL"

    if score >= settings["high_threshold"]:

        return "HIGH"

    if score >= settings["medium_threshold"]:

        return "MEDIUM"

    if score > 0:

        return "LOW"

    return "INFO"