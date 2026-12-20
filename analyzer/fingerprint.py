import hashlib
import json


def generate_hash(data):

    serialized = json.dumps(
        data,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":")
    )

    return hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()


def file_fingerprint(file_path):

    hasher = hashlib.sha256()

    with open(file_path, "rb") as file:

        for chunk in iter(
            lambda: file.read(65536),
            b""
        ):

            hasher.update(chunk)

    return hasher.hexdigest()


def event_fingerprint(event):

    return generate_hash({

        "source": event.get("source"),

        "timestamp": str(
            event.get("timestamp")
        ),

        "raw_log": (
            event.get("raw_log") or ""
        ).strip()

    })


def alert_fingerprint(alert):

    return generate_hash({

        "alert_type": alert.get("alert_type"),

        "source_ip": alert.get("source_ip"),

        "username": alert.get("username"),

        "evidence": (
            alert.get("evidence") or ""
        ).strip()

    })