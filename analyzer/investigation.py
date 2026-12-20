from datetime import timedelta

from sqlalchemy import or_

from database.models import LogEvent, Alert

from analyzer.mitre import get_mitre_information


MAX_RELATED_EVENTS = 200

MAX_RELATED_ALERTS = 50

ALLOWED_WINDOWS = {15, 30, 60, 360, 1440}


# ============================================================
# EXTRACT INVESTIGATION IDENTITIES
# ============================================================

def get_investigation_identities(alert):

    usernames = []

    if alert.username:

        usernames = [

            username.strip()

            for username in alert.username.split(",")

            if username.strip()

        ]

    return {

        "source_ip": alert.source_ip,

        "usernames": usernames

    }


# ============================================================
# LOCATE ORIGINAL EVIDENCE EVENTS
# ============================================================

def find_evidence_events(alert):

    if not alert.evidence:

        return []

    evidence_lines = [

        line.strip()

        for line in alert.evidence.splitlines()

        if line.strip()

    ]

    if not evidence_lines:

        return []

    evidence_lines = list(
        dict.fromkeys(evidence_lines)
    )[:500]

    query = LogEvent.query.filter(

        LogEvent.raw_log.in_(evidence_lines)

    )

    if alert.source_ip:

        query = query.filter(

            LogEvent.source_ip == alert.source_ip

        )

    return query.order_by(

        LogEvent.timestamp.desc(),

        LogEvent.id.desc()

    ).limit(MAX_RELATED_EVENTS).all()


# ============================================================
# DETERMINE INVESTIGATION TIME RANGE
# ============================================================

def get_investigation_window(alert, minutes):

    evidence_events = find_evidence_events(alert)

    if evidence_events:

        timestamps = [

            event.timestamp

            for event in evidence_events

            if event.timestamp

        ]

        if timestamps:

            first_event = min(timestamps)

            last_event = max(timestamps)

            return {

                "start": first_event - timedelta(
                    minutes=minutes
                ),

                "end": last_event + timedelta(
                    minutes=minutes
                ),

                "anchor": last_event,

                "basis": "MATCHED_LOG_EVIDENCE",

                "evidence_events": len(evidence_events)

            }

    return {

        "start": alert.timestamp - timedelta(
            minutes=minutes
        ),

        "end": alert.timestamp + timedelta(
            minutes=minutes
        ),

        "anchor": alert.timestamp,

        "basis": "ALERT_TIMESTAMP",

        "evidence_events": 0

    }


# ============================================================
# FIND RELATED SECURITY EVENTS
# ============================================================

def find_related_events(alert, window):

    identities = get_investigation_identities(alert)

    conditions = []

    if identities["source_ip"]:

        conditions.append(

            LogEvent.source_ip == identities["source_ip"]

        )

    if identities["usernames"]:

        conditions.append(

            LogEvent.username.in_(
                identities["usernames"]
            )

        )

    if not conditions:

        return [], 0

    query = LogEvent.query.filter(

        or_(*conditions),

        LogEvent.timestamp >= window["start"],

        LogEvent.timestamp <= window["end"]

    )

    total_matches = query.count()

    events = query.order_by(

        LogEvent.timestamp.asc(),

        LogEvent.id.asc()

    ).limit(MAX_RELATED_EVENTS).all()

    return events, total_matches


# ============================================================
# FIND RELATED SECURITY ALERTS
# ============================================================

def find_related_alerts(alert, minutes):

    identities = get_investigation_identities(alert)

    conditions = []

    if identities["source_ip"]:

        conditions.append(

            Alert.source_ip == identities["source_ip"]

        )

    if identities["usernames"]:

        conditions.append(

            Alert.username.in_(
                identities["usernames"]
            )

        )

    if not conditions:

        return []

    # Existing alert timestamps represent ingestion time.

    start = alert.timestamp - timedelta(
        minutes=minutes
    )

    end = alert.timestamp + timedelta(
        minutes=minutes
    )

    related_alerts = Alert.query.filter(

        Alert.id != alert.id,

        or_(*conditions),

        Alert.timestamp >= start,

        Alert.timestamp <= end

    ).order_by(

        Alert.timestamp.desc()

    ).limit(MAX_RELATED_ALERTS).all()

    results = []

    for related in related_alerts:

        information = get_mitre_information(
            related.alert_type
        )

        results.append({

            "id": related.id,

            "title": related.title,

            "alert_type": related.alert_type,

            "severity": related.severity,

            "risk_score": related.risk_score,

            "source_ip": related.source_ip,

            "username": related.username,

            "status": related.status,

            "timestamp": related.timestamp.isoformat(),

            "technique_id": information.get(
                "technique_id"
            )

        })

    return results


# ============================================================
# BUILD SECURITY EVENT TIMELINE
# ============================================================

def build_timeline(events, alert):

    timeline = []

    identities = get_investigation_identities(alert)

    for event in events:

        match_reasons = []

        if (

            identities["source_ip"]

            and event.source_ip == identities["source_ip"]

        ):

            match_reasons.append("Source IP")

        if event.username in identities["usernames"]:

            match_reasons.append("Username")

        timeline.append({

            "id": event.id,

            "timestamp": event.timestamp.isoformat(),

            "event_type": event.event_type,

            "source": event.source,

            "source_ip": event.source_ip,

            "username": event.username,

            "message": event.message,

            "risk_score": event.risk_score,

            "level": event.level,

            "match_reasons": match_reasons

        })

    return timeline


# ============================================================
# INVESTIGATION STATISTICS
# ============================================================

def calculate_statistics(events):

    failed_logins = 0

    successful_logins = 0

    high_risk_events = 0

    unique_ips = set()

    unique_users = set()

    for event in events:

        if event.event_type == "FAILED_LOGIN":

            failed_logins += 1

        elif event.event_type == "SUCCESSFUL_LOGIN":

            successful_logins += 1

        if event.risk_score >= 60:

            high_risk_events += 1

        if event.source_ip:

            unique_ips.add(event.source_ip)

        if event.username:

            unique_users.add(event.username)

    return {

        "displayed_events": len(events),

        "failed_logins": failed_logins,

        "successful_logins": successful_logins,

        "high_risk_events": high_risk_events,

        "unique_ips": len(unique_ips),

        "unique_users": len(unique_users)

    }


# ============================================================
# GENERATE COMPLETE INVESTIGATION
# ============================================================

def generate_investigation(alert, minutes=60):

    if minutes not in ALLOWED_WINDOWS:

        raise ValueError(
            "Unsupported investigation time window."
        )

    window = get_investigation_window(
        alert,
        minutes
    )

    events, total_matches = find_related_events(
        alert,
        window
    )

    related_alerts = find_related_alerts(
        alert,
        minutes
    )

    timeline = build_timeline(
        events,
        alert
    )

    statistics = calculate_statistics(events)

    statistics["related_alerts"] = len(
        related_alerts
    )

    statistics["total_matching_events"] = total_matches

    return {

        "alert_id": alert.id,

        "alert_title": alert.title,

        "window_minutes": minutes,

        "window": {

            "start": window["start"].isoformat(),

            "end": window["end"].isoformat(),

            "anchor": window["anchor"].isoformat(),

            "basis": window["basis"],

            "evidence_events": window["evidence_events"]

        },

        "identities": get_investigation_identities(alert),

        "statistics": statistics,

        "timeline": timeline,

        "related_alerts": related_alerts,

        "events_truncated": (
            total_matches > MAX_RELATED_EVENTS
        ),

        "related_alert_time_basis": "INGESTION_TIME",

        "related_alert_limit": MAX_RELATED_ALERTS

    }