import re

from collections import defaultdict, Counter
from datetime import datetime, timedelta
from urllib.parse import unquote

from analyzer.format_detector import WEB_PATTERN


# ============================================================
# WEB SECURITY DETECTION RULES
# ============================================================

WEB_SOURCE = "Web Access (Apache/Nginx)"

SIGNATURES = (

    (
        "SQL_INJECTION",
        "Possible SQL Injection",
        85,

        re.compile(
            r"\bunion\s+(?:all\s+|distinct\s+)?select\b"
            r"|[\x27\x22]\s*(?:or|and)\s+"
            r"[\x27\x22]?\d+[\x27\x22]?\s*"
            r"=\s*[\x27\x22]?\d+",
            re.IGNORECASE,
        ),
    ),

    (
        "XSS_ATTEMPT",
        "Possible Cross-Site Scripting",
        80,

        re.compile(
            r"<\s*script\b|javascript\s*:"
            r"|<[^<>]{0,500}\s+on(?:error|load|click)\s*=",
            re.IGNORECASE,
        ),
    ),

    (
        "DIRECTORY_TRAVERSAL",
        "Possible Directory Traversal",
        85,

        re.compile(
            r"(?:^|[/\\=?&])\.\.(?:[/\\]|$)"
        ),
    ),

)


# ============================================================
# NORMALIZE ENCODED REQUEST TARGETS
# ============================================================

def decode_target(value):

    for _ in range(2):

        decoded = unquote(value)

        if decoded == value:

            break

        value = decoded

    return value


def request_target(event):

    match = WEB_PATTERN.match(
        event.get("raw_log") or ""
    )

    if not match:

        return None

    request_line = match.group(4)

    parsed = re.match(
        r"^\S+\s+(.+?)\s+HTTP/\d+(?:\.\d+)?$",
        request_line,
        re.IGNORECASE,
    )

    if not parsed:

        return None

    target = parsed.group(1)

    path, separator, query = target.partition("?")

    path = decode_target(
        path[:16384]
    )

    query = decode_target(
        query[:16384].replace("+", " ")
    )

    return path, path + separator + query


# ============================================================
# UPDATE EVENT RISK
# ============================================================

def apply_risk(event, score):

    event["risk_score"] = max(
        event.get("risk_score", 0),
        score,
    )


# ============================================================
# TIME-WINDOW CORRELATION
# ============================================================

def burst_windows(
    items,
    threshold,
    minutes,
    distinct=False
):

    items = sorted(
        items,
        key=lambda item: item[0]["timestamp"],
    )

    window = timedelta(minutes=minutes)

    counts = Counter()

    left = 0
    right = 0

    while right < len(items):

        event, path = items[right]

        counts[path] += 1

        while (
            event["timestamp"]
            - items[left][0]["timestamp"]
            > window
        ):

            old_path = items[left][1]

            counts[old_path] -= 1

            if counts[old_path] == 0:

                del counts[old_path]

            left += 1

        count = (
            len(counts)
            if distinct
            else right - left + 1
        )

        if count < threshold:

            right += 1

            continue

        end = right + 1

        while (
            end < len(items)

            and items[end][0]["timestamp"]
            - items[left][0]["timestamp"]
            <= window
        ):

            end += 1

        yield items[left:end]

        counts.clear()

        left = right = end


# ============================================================
# MAIN WEB THREAT DETECTION ENGINE
# ============================================================

def detect_web_threats(
    events,
    settings,
    create_alert
):

    alerts = []

    denied = defaultdict(list)

    missing = defaultdict(list)

    for event in events:

        if event.get("source") != WEB_SOURCE:

            continue

        target = request_target(event)

        if not target:

            continue

        path, normalized = target

        # Signature-based detection

        for (
            alert_type,
            title,
            score,
            pattern
        ) in SIGNATURES:

            if pattern.search(normalized):

                apply_risk(event, score)

                alerts.append(
                    create_alert(
                        alert_type,
                        title,
                        (
                            "A suspicious HTTP request target "
                            "matched a detection rule. "
                            "Analyst review required."
                        ),
                        event,
                        score,
                        event.get("raw_log"),
                        settings,
                    )
                )

        ip = event.get("source_ip")

        # Correlation requires a reliable timestamp and IP.

        if (
            not ip

            or event.get("timestamp_inferred")

            or not isinstance(
                event.get("timestamp"),
                datetime
            )
        ):

            continue

        key = (
            event.get("source"),
            ip
        )

        # Repeated unauthorized or forbidden responses

        if event.get("event_type") in {

            "HTTP_UNAUTHORIZED",

            "HTTP_FORBIDDEN",

        }:

            denied[key].append(
                (event, path)
            )

        # Possible endpoint reconnaissance

        if event.get("event_type") == "HTTP_NOT_FOUND":

            missing[key].append(
                (event, path)
            )

    # Groups, threshold, window, distinct paths,
    # risk score, alert type and title.

    rules = (

        (
            denied,
            5,
            5,
            False,
            65,
            "HTTP_ACCESS_BURST",
            "Repeated HTTP Access Denials",
        ),

        (
            missing,
            8,
            2,
            True,
            60,
            "WEB_RECONNAISSANCE",
            "Possible Web Reconnaissance",
        ),

    )

    for (
        groups,
        threshold,
        minutes,
        distinct,
        score,
        alert_type,
        title
    ) in rules:

        for (_, ip), items in groups.items():

            for matched in burst_windows(
                items,
                threshold,
                minutes,
                distinct
            ):

                matched_events = [
                    event
                    for event, _ in matched
                ]

                count = (
                    len({
                        path
                        for _, path in matched
                    })

                    if distinct

                    else len(matched)
                )

                for event in matched_events:

                    apply_risk(event, score)

                description = (

                    f"{count} distinct missing paths "
                    f"from {ip} in {minutes} minutes."

                    if distinct

                    else

                    f"{count} denied HTTP requests "
                    f"from {ip} in {minutes} minutes."
                )

                evidence = (

                    f"First: "
                    f"{matched_events[0]['timestamp']}\n"

                    f"Last: "
                    f"{matched_events[-1]['timestamp']}\n"

                    f"Showing up to 10 of "
                    f"{len(matched_events)} matching logs:\n"

                    + "\n".join(
                        str(event.get("raw_log") or "")
                        for event in matched_events[:10]
                    )
                )

                alerts.append(
                    create_alert(
                        alert_type,
                        title,
                        description,
                        matched_events[-1],
                        score,
                        evidence,
                        settings,
                    )
                )

    return alerts