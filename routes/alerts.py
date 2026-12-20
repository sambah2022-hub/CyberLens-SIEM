import csv
import io

from flask import (
    Blueprint,
    render_template,
    request,
    jsonify,
    redirect,
    url_for,
    Response,
)

from sqlalchemy import or_

from database.database import db
from database.models import Alert

from analyzer.mitre import get_mitre_information


alerts_bp = Blueprint(
    "alerts",
    __name__,
    url_prefix="/alerts"
)


VALID_STATUSES = {
    "OPEN",
    "INVESTIGATING",
    "RESOLVED",
    "FALSE_POSITIVE"
}

VALID_SEVERITIES = {
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "INFO"
}


# ============================================================
# ALERT INTELLIGENCE
# ============================================================

def enrich_alert(alert):

    result = alert.to_dict()

    intelligence = get_mitre_information(
        alert.alert_type
    )

    result["mitre"] = intelligence

    result["technique_id"] = intelligence["technique_id"]

    result["technique_name"] = intelligence["technique_name"]

    result["tactic"] = intelligence["tactic"]

    result["confidence"] = intelligence["confidence"]

    result["recommendations"] = intelligence["recommendations"]

    result["mitre_reference"] = intelligence["reference"]

    return result


# ============================================================
# SEARCH AND FILTER ALERTS
# ============================================================

def get_filtered_alerts():

    query = Alert.query

    search = request.args.get(
        "search", ""
    ).strip()

    severity = request.args.get(
        "severity", ""
    ).upper()

    status = request.args.get(
        "status", ""
    ).upper()

    if search:

        keyword = f"%{search}%"

        query = query.filter(
            or_(
                Alert.title.ilike(keyword),
                Alert.description.ilike(keyword),
                Alert.source_ip.ilike(keyword),
                Alert.username.ilike(keyword),
                Alert.alert_type.ilike(keyword),
            )
        )

    if severity in VALID_SEVERITIES:

        query = query.filter(
            Alert.severity == severity
        )

    if status in VALID_STATUSES:

        query = query.filter(
            Alert.status == status
        )

    return query.order_by(
        Alert.timestamp.desc(),
        Alert.id.desc()
    )


# ============================================================
# SECURITY ALERTS PAGE
# ============================================================

@alerts_bp.route("/")
def alerts_page():

    page = request.args.get(
        "page",
        1,
        type=int
    )

    pagination = get_filtered_alerts().paginate(
        page=max(page, 1),
        per_page=25,
        error_out=False
    )

    total_alerts = Alert.query.count()

    open_alerts = Alert.query.filter_by(
        status="OPEN"
    ).count()

    critical_alerts = Alert.query.filter(

        Alert.severity == "CRITICAL",

        Alert.status.in_([
            "OPEN",
            "INVESTIGATING"
        ])

    ).count()

    resolved_alerts = Alert.query.filter_by(
        status="RESOLVED"
    ).count()

    return render_template(

        "alerts.html",

        alerts=pagination.items,

        pagination=pagination,

        total_alerts=total_alerts,

        open_alerts=open_alerts,

        critical_alerts=critical_alerts,

        resolved_alerts=resolved_alerts,

        get_mitre_information=get_mitre_information

    )


# ============================================================
# ALERT INVESTIGATION API
# ============================================================

@alerts_bp.route("/<int:alert_id>")
def alert_details(alert_id):

    alert = Alert.query.get_or_404(
        alert_id
    )

    return jsonify(
        enrich_alert(alert)
    )


# ============================================================
# MITRE ATT&CK SUMMARY API
# ============================================================

@alerts_bp.route("/mitre-summary")
def mitre_summary():

    rows = db.session.query(

        Alert.alert_type,

        db.func.count(Alert.id)

    ).group_by(
        Alert.alert_type
    ).all()

    techniques = {}

    unmapped_alerts = 0

    for alert_type, count in rows:

        information = get_mitre_information(
            alert_type
        )

        technique_id = information["technique_id"]

        if not technique_id:

            unmapped_alerts += count

            continue

        if technique_id not in techniques:

            techniques[technique_id] = {

                "technique_id": technique_id,

                "technique_name": information[
                    "technique_name"
                ],

                "tactic": information["tactic"],

                "reference": information["reference"],

                "alert_count": 0

            }

        techniques[technique_id]["alert_count"] += count

    results = sorted(

        techniques.values(),

        key=lambda item: item["alert_count"],

        reverse=True

    )

    return jsonify({

        "total_techniques": len(results),

        "mapped_alerts": sum(
            item["alert_count"]
            for item in results
        ),

        "unmapped_alerts": unmapped_alerts,

        "techniques": results

    })


# ============================================================
# UPDATE ALERT STATUS
# ============================================================

@alerts_bp.route(
    "/<int:alert_id>/status",
    methods=["POST"]
)
def update_status(alert_id):

    alert = Alert.query.get_or_404(
        alert_id
    )

    status = request.form.get(
        "status", ""
    ).strip().upper()

    if status not in VALID_STATUSES:

        return redirect(
            url_for(
                "alerts.alerts_page",
                error="Invalid alert status."
            )
        )

    try:

        alert.status = status

        db.session.commit()

        return redirect(

            url_for(

                "alerts.alerts_page",

                success=(
                    f"Alert #{alert.id} updated successfully."
                )

            )

        )

    except Exception:

        db.session.rollback()

        return redirect(

            url_for(

                "alerts.alerts_page",

                error="Unable to update alert status."

            )

        )


# ============================================================
# CSV EXPORT PROTECTION
# ============================================================

def safe_cell(value):

    if value is None:

        return ""

    value = str(value)

    if (

        value.lstrip().startswith(
            ("=", "+", "-", "@")
        )

        or value.startswith(
            ("\t", "\r", "\n")
        )

    ):

        return "'" + value

    return value


# ============================================================
# EXPORT SECURITY ALERTS
# ============================================================

@alerts_bp.route("/export")
def export_alerts():

    alerts = get_filtered_alerts().all()

    output = io.StringIO()

    writer = csv.writer(output)

    writer.writerow([

        "Alert ID",

        "Timestamp",

        "Alert Type",

        "Title",

        "Severity",

        "Source IP",

        "Username",

        "Risk Score",

        "Status",

        "Description",

        "MITRE Technique ID",

        "MITRE Technique",

        "Tactic",

        "Confidence",

        "Investigation Recommendations",

        "MITRE Reference"

    ])

    for alert in alerts:

        information = get_mitre_information(
            alert.alert_type
        )

        writer.writerow([

            alert.id,

            alert.timestamp.isoformat(),

            safe_cell(alert.alert_type),

            safe_cell(alert.title),

            safe_cell(alert.severity),

            safe_cell(alert.source_ip),

            safe_cell(alert.username),

            alert.risk_score,

            safe_cell(alert.status),

            safe_cell(alert.description),

            safe_cell(information["technique_id"]),

            safe_cell(information["technique_name"]),

            safe_cell(information["tactic"]),

            safe_cell(information["confidence"]),

            safe_cell(
                "; ".join(
                    information["recommendations"]
                )
            ),

            safe_cell(information["reference"])

        ])

    return Response(

        output.getvalue(),

        mimetype="text/csv",

        headers={

            "Content-Disposition":
                "attachment; filename=cyberlens_alerts.csv"

        }

    )