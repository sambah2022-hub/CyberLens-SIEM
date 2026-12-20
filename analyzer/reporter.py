from datetime import datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape

from sqlalchemy import func

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from database.database import db
from database.models import LogEvent, Alert, AnalysisRun


# ============================================================
# SECURITY ANALYTICS
# ============================================================

def generate_report_data(start_date=None, end_date=None):

    event_query = LogEvent.query
    alert_query = Alert.query
    run_query = AnalysisRun.query

    if start_date:
        event_query = event_query.filter(
            LogEvent.timestamp >= start_date
        )

        alert_query = alert_query.filter(
            Alert.timestamp >= start_date
        )

        run_query = run_query.filter(
            AnalysisRun.started_at >= start_date
        )

    if end_date:
        event_query = event_query.filter(
            LogEvent.timestamp < end_date
        )

        alert_query = alert_query.filter(
            Alert.timestamp < end_date
        )

        run_query = run_query.filter(
            AnalysisRun.started_at < end_date
        )

    total_events = event_query.count()
    total_alerts = alert_query.count()

    high_risk_events = event_query.filter(
        LogEvent.risk_score >= 60
    ).count()

    severity_distribution = {}

    for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:

        severity_distribution[severity] = alert_query.filter(
            Alert.severity == severity
        ).count()

    status_distribution = {}

    for status in [
        "OPEN",
        "INVESTIGATING",
        "RESOLVED",
        "FALSE_POSITIVE"
    ]:

        status_distribution[status] = alert_query.filter(
            Alert.status == status
        ).count()

    threat_rows = (
        alert_query.with_entities(
            Alert.alert_type,
            func.count(Alert.id)
        )
        .group_by(Alert.alert_type)
        .order_by(func.count(Alert.id).desc())
        .all()
    )

    threat_distribution = {
        name: count
        for name, count in threat_rows
    }

    ip_rows = (
        alert_query.with_entities(
            Alert.source_ip,
            func.count(Alert.id),
            func.max(Alert.risk_score)
        )
        .filter(Alert.source_ip.isnot(None))
        .filter(Alert.source_ip != "")
        .group_by(Alert.source_ip)
        .order_by(func.count(Alert.id).desc())
        .limit(10)
        .all()
    )

    top_ips = [
        {
            "ip": row[0],
            "alerts": row[1],
            "risk": row[2]
        }
        for row in ip_rows
    ]

    authentication = {
        "Successful": event_query.filter(
            LogEvent.message.ilike("%Accepted password%")
        ).count(),

        "Failed": event_query.filter(
            LogEvent.message.ilike("%Failed password%")
        ).count()
    }

    activity_rows = (
        event_query.with_entities(
            func.date(LogEvent.timestamp),
            func.count(LogEvent.id)
        )
        .group_by(func.date(LogEvent.timestamp))
        .order_by(func.date(LogEvent.timestamp))
        .all()
    )

    activity = {
        str(day): count
        for day, count in activity_rows
    }

    analysis_history = (
        run_query
        .order_by(AnalysisRun.started_at.desc())
        .limit(20)
        .all()
    )

    resolved = status_distribution["RESOLVED"]

    resolution_rate = round(
        resolved / total_alerts * 100, 1
    ) if total_alerts else 0

    return {
        "total_events": total_events,
        "total_alerts": total_alerts,
        "high_risk_events": high_risk_events,
        "resolution_rate": resolution_rate,
        "severity_distribution": severity_distribution,
        "status_distribution": status_distribution,
        "threat_distribution": threat_distribution,
        "authentication": authentication,
        "activity": activity,
        "top_ips": top_ips,
        "analysis_history": analysis_history
    }


# ============================================================
# PDF REPORT GENERATION
# ============================================================

def generate_pdf_report(data, period="All recorded data"):

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()
    elements = []

    elements.append(
        Paragraph("CyberLens SIEM", styles["Title"])
    )

    elements.append(
        Paragraph(
            "Security Intelligence Report",
            styles["Heading2"]
        )
    )

    elements.append(
        Paragraph(
            "Generated: " +
            datetime.now(timezone.utc).strftime(
                "%d %B %Y, %H:%M UTC"
            ),
            styles["Normal"]
        )
    )

    elements.append(
        Paragraph(
            "Reporting period: " + escape(period),
            styles["Normal"]
        )
    )

    elements.append(Spacer(1, 20))

    def add_table(title, headers, rows):

        elements.append(
            Paragraph(title, styles["Heading2"])
        )

        table_data = [headers] + [
            [
                Paragraph(
                    escape(str(value)),
                    styles["Normal"]
                )
                for value in row
            ]
            for row in rows
        ]

        table = Table(
            table_data,
            repeatRows=1,
            colWidths=[
                document.width / len(headers)
            ] * len(headers)
        )

        table.setStyle(TableStyle([

            ("BACKGROUND", (0, 0), (-1, 0),
             colors.HexColor("#14243D")),

            ("TEXTCOLOR", (0, 0), (-1, 0),
             colors.white),

            ("FONTNAME", (0, 0), (-1, 0),
             "Helvetica-Bold"),

            ("BOTTOMPADDING", (0, 0), (-1, 0), 12),

            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, colors.HexColor("#F1F5F9")]),

            ("VALIGN", (0, 0), (-1, -1), "TOP"),

            ("GRID", (0, 0), (-1, -1),
             0.4, colors.lightgrey),

            ("TOPPADDING", (0, 1), (-1, -1), 8),

            ("BOTTOMPADDING", (0, 1), (-1, -1), 8),

        ]))

        elements.append(table)
        elements.append(Spacer(1, 18))

    add_table(
        "1. Executive Security Summary",
        ["Metric", "Value"],
        [
            ["Total security events", data["total_events"]],
            ["Security alerts", data["total_alerts"]],
            ["High-risk events", data["high_risk_events"]],
            ["Alert resolution rate",
             f'{data["resolution_rate"]}%']
        ]
    )

    add_table(
        "2. Alert Severity Distribution",
        ["Severity", "Count"],
        list(data["severity_distribution"].items())
    )

    add_table(
        "3. Investigation Status",
        ["Status", "Count"],
        list(data["status_distribution"].items())
    )

    add_table(
        "4. Detected Threat Categories",
        ["Threat Type", "Count"],
        list(data["threat_distribution"].items())
    )

    add_table(
        "5. Top Alert-Associated IP Addresses",
        ["IP Address", "Alerts", "Maximum Risk"],
        [
            [item["ip"], item["alerts"], item["risk"]]
            for item in data["top_ips"]
        ]
    )

    add_table(
        "6. Password Authentication Analysis",
        ["Authentication Result", "Count"],
        list(data["authentication"].items())
    )

    add_table(
        "7. Security Event Activity",
        ["Date", "Events"],
        list(data["activity"].items())
    )

    add_table(
        "8. Recent Log Analysis History",
        ["Filename", "Events", "Alerts", "Status"],
        [
            [
                run.filename,
                run.total_events,
                run.alerts_generated,
                run.status
            ]
            for run in data["analysis_history"]
        ]
    )

    elements.append(
        Paragraph(
            "9. Security Recommendations",
            styles["Heading2"]
        )
    )

    recommendations = [
        "Investigate unresolved critical and high-severity alerts.",
        "Review repeated authentication failures.",
        "Validate suspicious IP addresses before taking action.",
        "Maintain updated detection rules and security policies.",
        "Review false positives and improve detection accuracy."
    ]

    for recommendation in recommendations:

        elements.append(
            Paragraph(
                "- " + recommendation,
                styles["Normal"]
            )
        )

        elements.append(Spacer(1, 7))

    elements.append(Spacer(1, 15))

    elements.append(
        Paragraph(
            "Generated automatically by CyberLens SIEM. "
            "Detection alerts require analyst validation.",
            styles["Italic"]
        )
    )

    def page_footer(canvas, doc):

        canvas.saveState()

        canvas.setFont("Helvetica", 9)

        canvas.setFillColor(colors.grey)

        canvas.drawString(
            40, 20,
            "CyberLens SIEM | Security Intelligence Report"
        )

        canvas.drawRightString(
            A4[0] - 40, 20,
            f"Page {doc.page}"
        )

        canvas.restoreState()

    document.build(
        elements,
        onFirstPage=page_footer,
        onLaterPages=page_footer
    )

    buffer.seek(0)

    return buffer