from collections import defaultdict, deque
from datetime import timedelta

from analyzer.risk_score import risk_level


def create_correlated_alert(
    alert_type,
    title,
    description,
    events,
    score,
    settings
):

    latest = events[-1]

    usernames = sorted({

        event["username"]

        for event in events

        if event.get("username")

    })

    for event in events:

        event["risk_score"] = max(
            event.get("risk_score", 0),
            score
        )

    return {

        "alert_type": alert_type,

        "severity": risk_level(score, settings),

        "title": title,

        "description": description,

        "source_ip": latest.get("source_ip"),

        "username": (
            ", ".join(usernames)[:150]
            if usernames else None
        ),

        "risk_score": score,

        "status": "OPEN",

        "evidence": "\n".join(

            str(event.get("raw_log") or "")

            for event in events
        )
    }


def group_authentication_events(events):

    grouped = defaultdict(list)

    for event in events:

        if event.get("timestamp_inferred"):
            continue

        if event.get("event_type") not in {
            "FAILED_LOGIN",
            "SUCCESSFUL_LOGIN"
        }:
            continue

        ip = event.get("source_ip")

        if ip:

            grouped[
                (event.get("source"), ip)
            ].append(event)

    for records in grouped.values():

        records.sort(
            key=lambda event: event["timestamp"]
        )

    return grouped


def detect_password_spraying(events, settings):

    alerts = []

    threshold = settings.get(
        "password_spray_threshold",
        5
    )

    window = timedelta(

        minutes=settings.get(
            "password_spray_window",
            10
        )
    )

    score = settings.get(
        "password_spray_score",
        85
    )

    grouped = group_authentication_events(events)

    for (source, ip), records in grouped.items():

        recent = deque()

        accounts = defaultdict(int)

        for event in records:

            if event["event_type"] != "FAILED_LOGIN":
                continue

            username = event.get("username")

            if not username:
                continue

            recent.append(event)

            accounts[username] += 1

            while recent and (

                event["timestamp"]
                - recent[0]["timestamp"]
                > window

            ):

                expired = recent.popleft()

                account = expired["username"]

                accounts[account] -= 1

                if accounts[account] == 0:

                    del accounts[account]

            if len(accounts) >= threshold:

                alerts.append(

                    create_correlated_alert(

                        "PASSWORD_SPRAYING",

                        "Potential Password Spraying",

                        (
                            f"Failed authentication attempts "
                            f"against {len(accounts)} distinct "
                            f"accounts from {ip}."
                        ),

                        list(recent),

                        score,

                        settings
                    )
                )

                recent.clear()
                accounts.clear()

    return alerts


def detect_suspicious_success(events, settings):

    alerts = []

    threshold = settings.get(
        "suspicious_login_threshold",
        5
    )

    window = timedelta(

        minutes=settings.get(
            "suspicious_login_window",
            10
        )
    )

    score = settings.get(
        "suspicious_login_score",
        95
    )

    grouped = group_authentication_events(events)

    for (source, ip), records in grouped.items():

        failures = defaultdict(deque)

        for event in records:

            username = event.get("username")

            if not username:
                continue

            history = failures[username]

            while history and (

                event["timestamp"]
                - history[0]["timestamp"]
                > window

            ):

                history.popleft()

            if event["event_type"] == "FAILED_LOGIN":

                history.append(event)

                continue

            if len(history) >= threshold:

                matched = list(history) + [event]

                alerts.append(

                    create_correlated_alert(

                        "SUSPICIOUS_LOGIN",

                        "Successful Login After Repeated Failures",

                        (
                            f"Account {username} successfully "
                            f"authenticated from {ip} after "
                            f"{len(history)} failed attempts."
                        ),

                        matched,

                        score,

                        settings
                    )
                )

            history.clear()

    return alerts


def correlate_events(events, settings):

    alerts = []

    if settings.get(
        "enable_password_spraying",
        True
    ):

        alerts.extend(

            detect_password_spraying(
                events,
                settings
            )
        )

    if settings.get(
        "enable_suspicious_login",
        True
    ):

        alerts.extend(

            detect_suspicious_success(
                events,
                settings
            )
        )

    return alerts