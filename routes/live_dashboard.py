from datetime import datetime, timezone

from flask import Blueprint, jsonify, request

from sqlalchemy import func

from database.database import db

from database.models import LogEvent, Alert

from analyzer.settings_manager import load_settings

from monitoring.service import monitoring_service


live_dashboard_bp = Blueprint(
    "live_dashboard",
    __name__,
    url_prefix="/api/dashboard"
)


# ============================================================
# LIVE DASHBOARD DATA
# ============================================================

@live_dashboard_bp.route("/live")
def live_dashboard_data():

    settings = load_settings()

    total_events = LogEvent.query.count()

    total_alerts = Alert.query.count()

    high_risk_events = LogEvent.query.filter(

        LogEvent.risk_score >= settings["high_threshold"]

    ).count()

    active_sources = db.session.query(

        func.count(func.distinct(LogEvent.source))

    ).scalar() or 0

    open_alerts = Alert.query.filter(

        Alert.status.in_(["OPEN", "INVESTIGATING"])

    ).count()

    critical_alerts = Alert.query.filter_by(

        severity="CRITICAL"

    ).count()

    latest_event_id = db.session.query(

        func.max(LogEvent.id)

    ).scalar() or 0

    latest_alert_id = db.session.query(

        func.max(Alert.id)

    ).scalar() or 0

    monitoring = monitoring_service.get_status()

    return jsonify({

        "success": True,

        "statistics": {

            "total_events": total_events,

            "total_alerts": total_alerts,

            "high_risk_events": high_risk_events,

            "active_sources": active_sources,

            "open_alerts": open_alerts,

            "critical_alerts": critical_alerts

        },

        "latest_event_id": latest_event_id,

        "latest_alert_id": latest_alert_id,

        "monitoring": monitoring,

        "updated_at": datetime.now(

            timezone.utc

        ).isoformat()

    })


# ============================================================
# NEW SECURITY ALERTS
# ============================================================

@live_dashboard_bp.route("/new-alerts")
def new_security_alerts():

    after_id = request.args.get(

        "after_id",

        default=0,

        type=int

    )

    after_id = max(after_id, 0)

    alerts = Alert.query.filter(

        Alert.id > after_id

    ).order_by(

        Alert.id.asc()

    ).limit(100).all()

    results = []

    for alert in alerts:

        results.append({

            "id": alert.id,

            "title": alert.title,

            "severity": alert.severity,

            "source_ip": alert.source_ip,

            "risk_score": alert.risk_score,

            "timestamp": (

                alert.timestamp.isoformat()

                if alert.timestamp

                else None

            )

        })

    return jsonify({

        "success": True,

        "alerts": results,

        "latest_id": (

            alerts[-1].id

            if alerts

            else after_id

        )

    })