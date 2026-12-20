import csv
import io

from datetime import datetime, timedelta

from flask import (
    Blueprint,
    render_template,
    request,
    send_file,
    Response
)

from analyzer.reporter import (
    generate_report_data,
    generate_pdf_report
)


reports_bp = Blueprint(
    "reports",
    __name__,
    url_prefix="/reports"
)


# ============================================================
# REPORT DATE FILTERS
# ============================================================

def get_report_dates():

    start = request.args.get("start_date", "").strip()
    end = request.args.get("end_date", "").strip()

    start_date = None
    end_date = None

    if start:

        start_date = datetime.strptime(
            start, "%Y-%m-%d"
        )

    if end:

        end_date = datetime.strptime(
            end, "%Y-%m-%d"
        ) + timedelta(days=1)

    if start_date and end_date:

        if start_date >= end_date:

            raise ValueError("Invalid date range.")

    return start_date, end_date


# ============================================================
# REPORTS PAGE
# ============================================================

@reports_bp.route("/")
def reports_page():

    try:

        start_date, end_date = get_report_dates()

    except ValueError:

        return "Invalid reporting date range.", 400

    data = generate_report_data(
        start_date,
        end_date
    )

    return render_template(
        "reports.html",
        report=data
    )


# ============================================================
# DOWNLOAD PDF REPORT
# ============================================================

@reports_bp.route("/pdf")
def download_pdf():

    try:

        start_date, end_date = get_report_dates()

    except ValueError:

        return "Invalid reporting date range.", 400

    data = generate_report_data(
        start_date,
        end_date
    )

    period = (
        request.args.get("start_date") or "Beginning"
    ) + " to " + (
        request.args.get("end_date") or "Latest"
    )

    pdf = generate_pdf_report(
        data,
        period
    )

    filename = (
        "CyberLens_Security_Report_"
        + datetime.now().strftime("%Y%m%d")
        + ".pdf"
    )

    return send_file(
        pdf,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename
    )


# ============================================================
# DOWNLOAD CSV REPORT
# ============================================================

@reports_bp.route("/csv")
def download_csv():

    try:

        start_date, end_date = get_report_dates()

    except ValueError:

        return "Invalid reporting date range.", 400

    data = generate_report_data(
        start_date,
        end_date
    )

    output = io.StringIO()
    writer = csv.writer(output)

    def safe_cell(value):

        value = str(value)

        if value.lstrip().startswith(
            ("=", "+", "-", "@")
        ) or value.startswith(("\t", "\r", "\n")):

            return "'" + value

        return value

    writer.writerow([
        "Category",
        "Metric",
        "Value"
    ])

    writer.writerow([
        "Overview",
        "Total Events",
        data["total_events"]
    ])

    writer.writerow([
        "Overview",
        "Total Alerts",
        data["total_alerts"]
    ])

    writer.writerow([
        "Overview",
        "High Risk Events",
        data["high_risk_events"]
    ])

    writer.writerow([
        "Overview",
        "Resolution Rate",
        data["resolution_rate"]
    ])

    for category in [
        "severity_distribution",
        "status_distribution",
        "threat_distribution",
        "authentication",
        "activity"
    ]:

        for name, value in data[category].items():

            writer.writerow([
                category,
                safe_cell(name),
                value
            ])

    for item in data["top_ips"]:

        writer.writerow([
            "Alert-associated IP",
            safe_cell(item["ip"]),
            item["alerts"]
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition":
                "attachment; filename=cyberlens_report.csv"
        }
    )