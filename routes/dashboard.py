from datetime import datetime, timedelta

from flask import Blueprint, render_template
from sqlalchemy import func

from database.database import db
from database.models import LogEvent, Alert

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/")
def dashboard():

    total_events = LogEvent.query.count()

    total_alerts = Alert.query.count()

    high_risk_events = LogEvent.query.filter(
        LogEvent.risk_score >= 60
    ).count()

    source_count = db.session.query(
        func.count(func.distinct(LogEvent.source))
    ).scalar() or 0

    recent_events = LogEvent.query.order_by(
        LogEvent.timestamp.desc(),
        LogEvent.id.desc()
    ).limit(10).all()

    recent_alerts = Alert.query.order_by(
        Alert.timestamp.desc(),
        Alert.id.desc()
    ).limit(10).all()

    top_ips = (
        db.session.query(
            LogEvent.source_ip,
            func.count(LogEvent.id).label("event_count")
        )
        .filter(LogEvent.source_ip.isnot(None))
        .filter(LogEvent.source_ip != "")
        .group_by(LogEvent.source_ip)
        .order_by(func.count(LogEvent.id).desc())
        .limit(5)
        .all()
    )

    today = datetime.now().date()
    start_date = today - timedelta(days=6)

    activity_labels = []
    activity_values = []

    for offset in range(7):

        day = start_date + timedelta(days=offset)

        count = LogEvent.query.filter(
            func.date(LogEvent.timestamp) == day.isoformat()
        ).count()

        activity_labels.append(day.strftime("%b %d"))
        activity_values.append(count)

    risk_distribution = {
        "Info": LogEvent.query.filter(
            LogEvent.risk_score == 0
        ).count(),

        "Low": LogEvent.query.filter(
            LogEvent.risk_score.between(1, 29)
        ).count(),

        "Medium": LogEvent.query.filter(
            LogEvent.risk_score.between(30, 59)
        ).count(),

        "High": LogEvent.query.filter(
            LogEvent.risk_score.between(60, 79)
        ).count(),

        "Critical": LogEvent.query.filter(
            LogEvent.risk_score >= 80
        ).count()
    }

    return render_template(
        "dashboard.html",
        total_events=total_events,
        total_alerts=total_alerts,
        high_risk_events=high_risk_events,
        source_count=source_count,
        recent_events=recent_events,
        recent_alerts=recent_alerts,
        top_ips=top_ips,
        activity_labels=activity_labels,
        activity_values=activity_values,
        risk_distribution=risk_distribution
    )