import json
import hashlib

from datetime import datetime, timedelta

from sqlalchemy import text

from database.database import db

from analyzer.detector import detect_brute_force
from analyzer.correlation import correlate_events


CORRELATION_TYPES = {
    "BRUTE_FORCE",
    "PASSWORD_SPRAYING",
    "SUSPICIOUS_LOGIN"
}

AUTHENTICATION_TYPES = {
    "FAILED_LOGIN",
    "SUCCESSFUL_LOGIN"
}

MAX_HISTORY_EVENTS = 50000


# ============================================================
# SERIALIZE SECURITY EVENT
# ============================================================

def serialize_event(event):

    data = dict(event)

    data["timestamp"] = event["timestamp"].isoformat()

    return json.dumps(
        data,
        ensure_ascii=False
    )


# ============================================================
# DESERIALIZE SECURITY EVENT
# ============================================================

def deserialize_event(payload):

    event = json.loads(payload)

    event["timestamp"] = datetime.fromisoformat(
        event["timestamp"]
    )

    return event


# ============================================================
# DETERMINE CORRELATION WINDOW
# ============================================================

def get_correlation_window(settings):

    return max(

        settings["brute_force_window"],

        settings["password_spray_window"],

        settings["suspicious_login_window"]

    )


# ============================================================
# SAVE AUTHENTICATION HISTORY
# ============================================================

def store_event_history(source_path, events):

    for event in events:

        if event.get("timestamp_inferred"):
            continue

        if event.get("event_type") not in AUTHENTICATION_TYPES:
            continue

        if not event.get("source_ip"):
            continue

        db.session.execute(

            text("""
                INSERT INTO monitoring_event_history (
                    source_path,
                    event_timestamp,
                    event_data
                )
                VALUES (
                    :source_path,
                    :event_timestamp,
                    :event_data
                )
            """),

            {
                "source_path": str(source_path),

                "event_timestamp": event["timestamp"].isoformat(),

                "event_data": serialize_event(event)
            }

        )


# ============================================================
# LOAD CORRELATION HISTORY
# ============================================================

def load_event_history(
    source_path,
    start_time,
    end_time
):

    rows = db.session.execute(

        text("""
            SELECT event_data
            FROM monitoring_event_history
            WHERE source_path = :source_path
              AND event_timestamp >= :start_time
              AND event_timestamp <= :end_time
            ORDER BY event_timestamp DESC, id DESC
            LIMIT :limit
        """),

        {
            "source_path": str(source_path),

            "start_time": start_time.isoformat(),

            "end_time": end_time.isoformat(),

            "limit": MAX_HISTORY_EVENTS
        }

    ).fetchall()

    events = [

        deserialize_event(row[0])

        for row in rows

    ]

    events.sort(
        key=lambda event: event["timestamp"]
    )

    return events


# ============================================================
# CORRELATED ALERT FINGERPRINT
# ============================================================

def generate_correlation_fingerprint(
    source_path,
    alert
):

    evidence = alert.get("evidence") or ""

    payload = {

        "source_path": str(source_path),

        "alert_type": alert["alert_type"],

        "source_ip": alert.get("source_ip"),

        "username": alert.get("username"),

        "evidence": evidence

    }

    serialized = json.dumps(

        payload,

        sort_keys=True,

        ensure_ascii=False

    )

    return hashlib.sha256(

        serialized.encode("utf-8")

    ).hexdigest()


# ============================================================
# REGISTER UNIQUE CORRELATED ALERT
# ============================================================

def register_correlated_alert(
    source_path,
    alert
):

    fingerprint = generate_correlation_fingerprint(
        source_path,
        alert
    )

    result = db.session.execute(

        text("""
            INSERT INTO monitoring_alert_registry (
                fingerprint,
                source_path,
                alert_type
            )
            VALUES (
                :fingerprint,
                :source_path,
                :alert_type
            )
            ON CONFLICT(fingerprint) DO NOTHING
        """),

        {
            "fingerprint": fingerprint,

            "source_path": str(source_path),

            "alert_type": alert["alert_type"]
        }

    )

    return result.rowcount == 1


# ============================================================
# CHECK WHETHER ALERT CONTAINS NEW EVIDENCE
# ============================================================

def contains_new_evidence(alert, events):

    evidence_lines = set(

        (alert.get("evidence") or "").splitlines()

    )

    return any(

        event.get("raw_log") in evidence_lines

        for event in events

        if event.get("raw_log")

    )


# ============================================================
# REMOVE EXPIRED CORRELATION HISTORY
# ============================================================

def cleanup_history(source_path):

    cutoff = datetime.utcnow() - timedelta(days=7)

    db.session.execute(

        text("""
            DELETE FROM monitoring_event_history
            WHERE source_path = :source_path
              AND created_at < :cutoff
        """),

        {
            "source_path": str(source_path),

            "cutoff": cutoff.strftime(
                "%Y-%m-%d %H:%M:%S"
            )
        }

    )


# ============================================================
# CROSS-BATCH CORRELATION ENGINE
# ============================================================

def correlate_monitoring_events(
    source_path,
    new_events,
    settings
):

    authentication_events = [

        event

        for event in new_events

        if event.get("event_type") in AUTHENTICATION_TYPES

        and not event.get("timestamp_inferred")

        and event.get("source_ip")

    ]

    if not authentication_events:

        return []

    window_minutes = get_correlation_window(
        settings
    )

    earliest = min(

        event["timestamp"]

        for event in authentication_events

    )

    latest = max(

        event["timestamp"]

        for event in authentication_events

    )

    start_time = earliest - timedelta(
        minutes=window_minutes
    )

    end_time = latest + timedelta(
        minutes=window_minutes
    )

    # Save current batch in persistent history

    store_event_history(

        source_path,

        authentication_events

    )

    # Load previous and current authentication events

    history = load_event_history(

        source_path,

        start_time,

        end_time

    )

    detected_alerts = []

    # Detect brute force across multiple batches

    if settings["enable_brute_force"]:

        detected_alerts.extend(

            detect_brute_force(

                history,

                settings

            )

        )

    # Detect password spraying and suspicious login

    detected_alerts.extend(

        correlate_events(

            history,

            settings

        )

    )

    unique_alerts = []

    for alert in detected_alerts:

        if not contains_new_evidence(

            alert,

            authentication_events

        ):

            continue

        if register_correlated_alert(

            source_path,

            alert

        ):

            unique_alerts.append(alert)

    # Propagate correlated risk scores to new events

    for alert in detected_alerts:

        evidence_lines = set(

            (alert.get("evidence") or "").splitlines()

        )

        for event in new_events:

            if event.get("raw_log") in evidence_lines:

                event["risk_score"] = max(

                    event.get("risk_score", 0),

                    alert["risk_score"]

                )

    cleanup_history(source_path)

    return unique_alerts