import hashlib
import json

from datetime import datetime
from pathlib import Path

from sqlalchemy import text

from analyzer.parser import parse_log_line
from analyzer.detector import analyze_events
from analyzer.settings_manager import load_settings

from monitoring.correlation_engine import (
    correlate_monitoring_events,
    CORRELATION_TYPES
)

from database.database import db

from database.models import (
    LogEvent,
    Alert,
    AnalysisRun
)


# ============================================================
# GENERATE MONITORING BATCH FINGERPRINT
# ============================================================

def generate_batch_fingerprint(file_path, batch):

    payload = {

        "source_path": str(
            Path(file_path).resolve()
        ),

        "file_identity": batch["file_identity"],

        "start_position": batch["start_position"],

        "end_position": batch["end_position"],

        "lines": batch["lines"]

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
# AUTOMATIC MONITORING INGESTION
# ============================================================

def ingest_monitoring_batch(file_path, batch):

    if not batch["lines"]:

        return {

            "success": True,

            "duplicate": False,

            "events_analyzed": 0,

            "alerts_generated": 0

        }

    fingerprint = generate_batch_fingerprint(

        file_path,

        batch

    )

    source_path = str(
        Path(file_path).resolve()
    )

    try:

        # Reserve monitoring batch

        reservation = db.session.execute(

            text("""
                INSERT INTO monitoring_batches (
                    fingerprint,
                    source_path,
                    start_position,
                    end_position
                )
                VALUES (
                    :fingerprint,
                    :source_path,
                    :start_position,
                    :end_position
                )
                ON CONFLICT(fingerprint) DO NOTHING
            """),

            {
                "fingerprint": fingerprint,

                "source_path": source_path,

                "start_position": batch["start_position"],

                "end_position": batch["end_position"]
            }

        )

        if reservation.rowcount == 0:

            db.session.rollback()

            return {

                "success": True,

                "duplicate": True,

                "events_analyzed": 0,

                "alerts_generated": 0

            }

        # Load detection configuration

        settings = load_settings()

        # Parse newly collected security events

        events = []

        for line in batch["lines"]:

            event = parse_log_line(

                line,

                source="Linux Auth"

            )

            if event:

                events.append(event)

        # Run existing detection engine

        events, batch_alerts = analyze_events(
            events
        )

        # Retain non-correlation detections

        detected_alerts = [

            alert

            for alert in batch_alerts

            if alert["alert_type"] not in CORRELATION_TYPES

        ]

        # Run persistent cross-batch correlation

        correlated_alerts = correlate_monitoring_events(

            source_path,

            events,

            settings

        )

        detected_alerts.extend(
            correlated_alerts
        )

        # Create analysis history

        analysis_run = AnalysisRun(

            filename=Path(file_path).name,

            source_type="Live Monitoring",

            started_at=datetime.utcnow(),

            status="RUNNING"

        )

        db.session.add(analysis_run)

        # Store security events

        for event in events:

            db.session.add(

                LogEvent(

                    timestamp=event["timestamp"],

                    level=event["level"],

                    source=event["source"],

                    event_type=event["event_type"],

                    username=event["username"],

                    source_ip=event["source_ip"],

                    message=event["message"],

                    raw_log=event["raw_log"],

                    risk_score=event["risk_score"]

                )

            )

        # Store detected security alerts

        for alert in detected_alerts:

            db.session.add(

                Alert(

                    alert_type=alert["alert_type"],

                    severity=alert["severity"],

                    title=alert["title"],

                    description=alert["description"],

                    source_ip=alert["source_ip"],

                    username=alert["username"],

                    risk_score=alert["risk_score"],

                    status=alert["status"],

                    evidence=alert["evidence"]

                )

            )

        # Complete analysis record

        analysis_run.total_events = len(events)

        analysis_run.alerts_generated = len(
            detected_alerts
        )

        analysis_run.completed_at = datetime.utcnow()

        analysis_run.status = "COMPLETED"

        # Update monitoring batch statistics

        db.session.execute(

            text("""
                UPDATE monitoring_batches
                SET events_count = :events_count,
                    alerts_count = :alerts_count
                WHERE fingerprint = :fingerprint
            """),

            {
                "events_count": len(events),

                "alerts_count": len(detected_alerts),

                "fingerprint": fingerprint
            }

        )

        # Commit events, alerts, correlation history
        # and batch registration together

        db.session.commit()

        return {

            "success": True,

            "duplicate": False,

            "events_analyzed": len(events),

            "alerts_generated": len(detected_alerts),

            "correlated_alerts": len(correlated_alerts)

        }

    except Exception:

        db.session.rollback()

        raise