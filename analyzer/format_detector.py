import csv
import re

from pathlib import Path


MAX_UPLOAD_SIZE = 10 * 1024 * 1024

MAX_EVENTS = 20000

ALLOWED_EXTENSIONS = {
    ".log",
    ".txt",
    ".csv",
    ".json",
}


SYSLOG_PATTERN = re.compile(
    r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    r"\s+(\d{1,2})\s+"
    r"(\d{2}:\d{2}:\d{2})\s+(.+)$",
    re.IGNORECASE,
)


WEB_PATTERN = re.compile(
    r'^(\S+)\s+\S+\s+(\S+)\s+'
    r'\[([^\]]+)\]\s+'
    r'"([^"]*)"\s+'
    r'(\d{3})\s+(\d+|-)(?:\s+.*)?$'
)


STRUCTURED_FIELDS = {
    "timestamp",
    "timecreated",
    "datetime",
    "dateandtime",
    "eventid",
    "eventtype",
    "message",
    "sourceip",
    "ipaddress",
    "username",
    "targetusername",
}


def normalize_field(value):

    return re.sub(
        r"[^a-z0-9]",
        "",
        str(value).lower()
    )


def read_log_text(file_path):

    file_path = Path(file_path)

    if file_path.stat().st_size > MAX_UPLOAD_SIZE:

        raise ValueError(
            "Maximum file size is 10 MB."
        )

    content = file_path.read_bytes()

    if not content:

        raise ValueError(
            "The selected file is empty."
        )

    if len(content) > MAX_UPLOAD_SIZE:

        raise ValueError(
            "Maximum file size is 10 MB."
        )

    try:

        if content.startswith(
            (b"\xff\xfe", b"\xfe\xff")
        ):

            return content.decode("utf-16")

        return content.decode("utf-8-sig")

    except UnicodeError:

        raise ValueError(
            "Unsupported file encoding. "
            "Use a UTF-8 or UTF-16 text export."
        )


def detect_format(content, suffix=""):

    content = content.strip()
    suffix = suffix.lower()

    if not content:

        raise ValueError(
            "No log content was found."
        )

    if suffix == ".json" or content.startswith(
        ("{", "[")
    ):

        return "json"

    if suffix == ".csv":

        return "csv"

    first_line = content.splitlines()[0]

    try:

        headers = next(
            csv.reader([first_line])
        )

        normalized_headers = {
            normalize_field(header)
            for header in headers
        }

        if (
            len(headers) > 1
            and normalized_headers.intersection(
                STRUCTURED_FIELDS
            )
        ):

            return "csv"

    except csv.Error:

        pass

    for line in content.splitlines():

        line = line.strip()

        if (
            SYSLOG_PATTERN.match(line)
            or WEB_PATTERN.match(line)
        ):

            return "text"

    raise ValueError(
        "Unrecognized log format. "
        "Upload a supported security log file."
    )