import re

from pathlib import Path
from datetime import datetime

from analyzer.format_detector import (

    SYSLOG_PATTERN,

    WEB_PATTERN,

    MAX_EVENTS,

    detect_format,

    read_log_text,

)

from analyzer.structured_parser import (

    valid_ip,

    normalize_timestamp,

    parse_structured_logs,

)


FAILED_LOGIN_PATTERNS = [

    "failed password",

    "authentication failure",

    "failed login",

    "login failed",

    "invalid user",

]


SUCCESS_LOGIN_PATTERNS = [

    "accepted password",

    "accepted publickey",

    "successful login",

    "login successful",

]


def parse_timestamp(month, day, time):

    try:

        return datetime.strptime(

            f"{datetime.now().year} {month} {day} {time}",

            "%Y %b %d %H:%M:%S",

        )

    except ValueError:

        return datetime.now()


def detect_event_type(message):

    text = message.lower()

    if any(
        pattern in text
        for pattern in FAILED_LOGIN_PATTERNS
    ):

        return "FAILED_LOGIN"

    if any(
        pattern in text
        for pattern in SUCCESS_LOGIN_PATTERNS
    ):

        return "SUCCESSFUL_LOGIN"

    if re.search(

        r"\b(?:useradd|adduser)\[\d+\]:.*new user:",

        text

    ):

        return "ACCOUNT_CREATED"

    if "sudo" in text and "command=" in text:

        return "SUDO_ACTIVITY"

    if "session opened" in text:

        return "SESSION_OPENED"

    if "session closed" in text:

        return "SESSION_CLOSED"

    if "sudo" in text:

        return "SUDO_ACTIVITY"

    return "SYSTEM_EVENT"


def extract_username(message):

    patterns = [

        r"for invalid user\s+([A-Za-z0-9._-]+)",

        r"(?:failed password|accepted password|"
        r"accepted publickey)\s+for\s+"
        r"([A-Za-z0-9._-]+)",

        r"for user\s+([A-Za-z0-9._-]+)",

        r"\bname=([A-Za-z0-9._-]+)",

        r"\buser=([A-Za-z0-9._-]+)",

        r"\buser\s+([A-Za-z0-9._-]+)",

    ]

    for pattern in patterns:

        match = re.search(

            pattern,

            message,

            re.IGNORECASE,

        )

        if match:

            return match.group(1)

    return None


def extract_ip(message):

    candidates = re.findall(

        r"(?:\bfrom\s+|\brhost=|\bsrc=)"
        r"([0-9a-fA-F:.]+)",

        message,

        re.IGNORECASE,

    )

    candidates.extend(

        re.findall(

            r"\b(?:\d{1,3}\.){3}\d{1,3}\b",

            message,

        )

    )

    for candidate in candidates:

        address = valid_ip(candidate)

        if address:

            return address

    return None


def parse_web_log(line):

    match = WEB_PATTERN.match(line)

    if not match:

        return None

    source_ip = valid_ip(
        match.group(1)
    )

    username = match.group(2)

    if username == "-":

        username = None

    timestamp, inferred = normalize_timestamp(
        match.group(3)
    )

    http_request = match.group(4)

    status_code = int(
        match.group(5)
    )

    response_size = match.group(6)

    level = "INFO"

    event_type = "HTTP_REQUEST"

    if status_code == 401:

        event_type = "HTTP_UNAUTHORIZED"

        level = "WARNING"

    elif status_code == 403:

        event_type = "HTTP_FORBIDDEN"

        level = "WARNING"

    elif status_code == 404:

        event_type = "HTTP_NOT_FOUND"

        level = "WARNING"

    elif 400 <= status_code < 500:

        event_type = "HTTP_CLIENT_ERROR"

        level = "WARNING"

    elif status_code >= 500:

        event_type = "HTTP_SERVER_ERROR"

        level = "ERROR"

    message = (

        f"{http_request} | "

        f"HTTP {status_code} | "

        f"Response size: {response_size}"

    )

    return {

        "timestamp": timestamp,

        "timestamp_inferred": inferred,

        "level": level,

        "source": "Web Access (Apache/Nginx)",

        "event_type": event_type,

        "username": username,

        "source_ip": source_ip,

        "message": message,

        "raw_log": line,

    }


def parse_log_line(
    line,
    source="Linux Auth"
):

    line = line.strip()

    if not line:

        return None

    # Apache and Nginx access logs

    web_event = parse_web_log(line)

    if web_event:

        return web_event

    # Linux authentication and syslog

    match = SYSLOG_PATTERN.match(line)

    timestamp_inferred = False

    if match:

        try:

            timestamp = datetime.strptime(

                f"{datetime.now().year} "
                f"{match.group(1)} "
                f"{match.group(2)} "
                f"{match.group(3)}",

                "%Y %b %d %H:%M:%S",

            )

        except ValueError:

            timestamp = datetime.now()

            timestamp_inferred = True

        message = match.group(4)

    else:

        timestamp = datetime.now()

        message = line

        timestamp_inferred = True

    event_type = detect_event_type(
        message
    )

    username = extract_username(
        message
    )

    source_ip = extract_ip(
        message
    )

    level = (

        "WARNING"

        if event_type == "FAILED_LOGIN"

        else "INFO"

    )

    return {

        "timestamp": timestamp,

        "timestamp_inferred": timestamp_inferred,

        "level": level,

        "source": source,

        "event_type": event_type,

        "username": username,

        "source_ip": source_ip,

        "message": message,

        "raw_log": line,

    }


def parse_log_file(
    file_path,
    source="Linux Auth"
):

    file_path = Path(file_path)

    content = read_log_text(file_path)

    file_format = detect_format(

        content,

        file_path.suffix,

    )

    if file_format in {"json", "csv"}:

        return parse_structured_logs(

            content,

            file_format,

            detect_event_type,

        )

    events = []

    for line_number, line in enumerate(

        content.splitlines(),

        start=1,

    ):

        event = parse_log_line(

            line,

            source=source,

        )

        if event:

            if len(events) >= MAX_EVENTS:

                raise ValueError(
                    "Maximum 20,000 events per import."
                )

            event["line_number"] = line_number

            events.append(event)

    return events