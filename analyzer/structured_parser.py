import csv
import io
import json
import ipaddress
import re

from datetime import datetime

from analyzer.format_detector import (
    normalize_field,
    MAX_EVENTS,
)


WINDOWS_EVENT_TYPES = {

    "4624": "SUCCESSFUL_LOGIN",

    "4625": "FAILED_LOGIN",

    "4634": "SESSION_CLOSED",

    "4647": "SESSION_CLOSED",

    "4720": "ACCOUNT_CREATED",

    "4722": "ACCOUNT_ENABLED",

    "4725": "ACCOUNT_DISABLED",

    "4726": "ACCOUNT_DELETED",

    "4740": "ACCOUNT_LOCKED",
}


def valid_ip(value):

    if not value or value == "-":

        return None

    try:

        return str(
            ipaddress.ip_address(
                str(value).strip()
            )
        )

    except ValueError:

        return None


def normalize_timestamp(value):

    if value:

        value = str(value).strip()

        # ISO timestamps
        try:

            if re.search(
                r"[T ]\d{2}:\d{2}",
                value
            ):

                timestamp = datetime.fromisoformat(
                    value.replace("Z", "+00:00")
                )

                if timestamp.tzinfo is not None:

                    timestamp = timestamp.astimezone().replace(
                        tzinfo=None
                    )

                return timestamp, False

        except ValueError:

            pass

        formats = [

            "%Y-%m-%d %H:%M:%S",

            "%m/%d/%Y %I:%M:%S %p",

            "%d/%b/%Y:%H:%M:%S %z",

        ]

        for date_format in formats:

            try:

                timestamp = datetime.strptime(
                    value,
                    date_format
                )

                if timestamp.tzinfo is not None:

                    timestamp = timestamp.astimezone().replace(
                        tzinfo=None
                    )

                return timestamp, False

            except ValueError:

                continue

    return datetime.now(), True


def normalize_record(
    record,
    file_format,
    detect_event_type
):

    if not isinstance(record, dict):

        raise ValueError(
            "Each structured log record "
            "must be an object."
        )

    fields = {

        normalize_field(key): value

        for key, value in record.items()

        if key is not None
    }

    def get_value(*names):

        for name in names:

            value = fields.get(
                normalize_field(name)
            )

            if isinstance(
                value,
                (str, int, float)
            ):

                value = str(value).strip()

                if value and value != "-":

                    return value

        return None

    timestamp_value = get_value(

        "timestamp",

        "timecreated",

        "datetime",

        "dateandtime",

        "time",
    )

    timestamp, inferred = normalize_timestamp(
        timestamp_value
    )

    event_id = get_value("eventid")

    provider = get_value(
        "providername",
        "provider",
        "source"
    )

    if (
        not event_id
        and provider
        and "security-auditing" in provider.lower()
    ):

        event_id = get_value("id")

    message = get_value(

        "message",

        "description",

        "details",

    )

    username = get_value(

        "targetusername",

        "username",

        "user",

        "accountname",

    )

    source_ip = valid_ip(
        get_value(

            "sourceip",

            "ipaddress",

            "srcip",

            "clientip",

            "ip",

        )
    )

    explicit_type = get_value("eventtype")

    if not any([

        timestamp_value,

        event_id,

        message,

        explicit_type,

    ]):

        raise ValueError(
            "Structured records must contain "
            "recognizable security event fields."
        )

    is_windows = (

        bool(
            provider
            and "security-auditing" in provider.lower()
        )

        or (

            event_id in WINDOWS_EVENT_TYPES

            and (

                not provider

                or "security" in provider.lower()

            )
        )
    )

    if is_windows:

        source = "Windows Security"

        event_type = WINDOWS_EVENT_TYPES.get(
            event_id,
            "WINDOWS_EVENT"
        )

        if not message:

            message = (
                f"Windows Security Event ID {event_id}"
            )

    else:

        source = (
            "Structured CSV"
            if file_format == "csv"
            else "Structured JSON"
        )

        if not message:

            message = (
                explicit_type
                or "Structured security event"
            )

        if explicit_type:

            event_type = re.sub(
                r"[^A-Z0-9_]",
                "_",
                explicit_type.upper()
            )[:80]

            aliases = {

                "LOGIN_FAILED": "FAILED_LOGIN",

                "LOGIN_SUCCESS": "SUCCESSFUL_LOGIN",

                "LOGIN_SUCCESSFUL": "SUCCESSFUL_LOGIN",

            }

            event_type = aliases.get(
                event_type,
                event_type
            )

        else:

            event_type = detect_event_type(
                message
            )

    level = (
        get_value("level", "severity")
        or "INFO"
    ).upper()

    level_aliases = {

        "INFORMATION": "INFO",

        "WARN": "WARNING",

        "ERR": "ERROR",

        "AUDIT FAILURE": "WARNING",

        "AUDIT SUCCESS": "INFO",

    }

    level = level_aliases.get(
        level,
        level
    )

    if event_type == "FAILED_LOGIN":

        level = "WARNING"

    if level not in {
        "INFO",
        "WARNING",
        "ERROR",
        "CRITICAL",
        "DEBUG",
    }:

        level = "INFO"

    return {

        "timestamp": timestamp,

        "timestamp_inferred": inferred,

        "source": source,

        "event_type": event_type,

        "level": level,

        "username": username,

        "source_ip": source_ip,

        "message": message,

        "raw_log": json.dumps(
            record,
            ensure_ascii=False,
            default=str
        ),

    }


def parse_structured_logs(
    content,
    file_format,
    detect_event_type
):

    try:

        if file_format == "json":

            data = json.loads(content)

            if isinstance(data, dict):

                if "events" in data:

                    records = data["events"]

                else:

                    records = [data]

            elif isinstance(data, list):

                records = data

            else:

                raise ValueError(
                    "Invalid JSON log structure."
                )

            if not isinstance(records, list):

                raise ValueError(
                    "JSON events must be an array."
                )

        else:

            reader = csv.DictReader(
                io.StringIO(content),
                strict=True
            )

            if not reader.fieldnames:

                raise ValueError(
                    "CSV headers are missing."
                )

            records = reader

        events = []

        for index, record in enumerate(
            records,
            start=1
        ):

            if index > MAX_EVENTS:

                raise ValueError(
                    "Maximum 20,000 events per import."
                )

            if (
                isinstance(record, dict)
                and None in record
            ):

                raise ValueError(
                    "Invalid CSV column structure."
                )

            event = normalize_record(

                record,

                file_format,

                detect_event_type,

            )

            event["line_number"] = index

            events.append(event)

        return events

    except (json.JSONDecodeError, csv.Error):

        raise ValueError(
            "The structured log file is malformed."
        )