import csv
import io

from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from flask import (

    Blueprint,

    jsonify,

    request,

    render_template,

    redirect,

    url_for,

    Response,

    current_app,

)

from sqlalchemy import or_, text

from werkzeug.utils import secure_filename

from config import LOG_DIR, UPLOAD_DIR

from analyzer.parser import parse_log_file

from analyzer.detector import analyze_events

from analyzer.fingerprint import file_fingerprint

from analyzer.format_detector import (

    ALLOWED_EXTENSIONS,

    MAX_UPLOAD_SIZE,

)

from database.database import db

from database.models import (

    LogEvent,

    Alert,

    AnalysisRun,

)


logs_bp = Blueprint(

    "logs",

    __name__,

    url_prefix="/logs"

)


def utc_now():

    return datetime.now(
        timezone.utc
    ).replace(tzinfo=None)


def get_filters():

    return {

        key: request.args.get(key, "").strip()

        for key in [

            "search",

            "severity",

            "event_type",

            "source",

            "start_date",

            "end_date",

        ]

    }


# ============================================================
# FILTER EVENTS
# ============================================================

def get_filtered_events():

    query = LogEvent.query

    filters = get_filters()

    if filters["search"]:

        keyword = f"%{filters['search']}%"

        query = query.filter(

            or_(

                LogEvent.source_ip.ilike(keyword),

                LogEvent.username.ilike(keyword),

                LogEvent.message.ilike(keyword),

                LogEvent.event_type.ilike(keyword),

                LogEvent.source.ilike(keyword),

            )

        )

    severity = filters["severity"]

    if severity == "info":

        query = query.filter(
            LogEvent.risk_score == 0
        )

    elif severity == "low":

        query = query.filter(
            LogEvent.risk_score.between(1, 29)
        )

    elif severity == "medium":

        query = query.filter(
            LogEvent.risk_score.between(30, 59)
        )

    elif severity == "high":

        query = query.filter(
            LogEvent.risk_score.between(60, 79)
        )

    elif severity == "critical":

        query = query.filter(
            LogEvent.risk_score >= 80
        )

    if filters["event_type"]:

        query = query.filter(

            LogEvent.event_type ==
            filters["event_type"]

        )

    if filters["source"]:

        query = query.filter(

            LogEvent.source ==
            filters["source"]

        )

    if filters["start_date"]:

        start_date = datetime.strptime(

            filters["start_date"],

            "%Y-%m-%d"

        )

        query = query.filter(

            LogEvent.timestamp >= start_date

        )

    if filters["end_date"]:

        end_date = datetime.strptime(

            filters["end_date"],

            "%Y-%m-%d"

        ) + timedelta(days=1)

        query = query.filter(

            LogEvent.timestamp < end_date

        )

    return query.order_by(

        LogEvent.timestamp.desc(),

        LogEvent.id.desc()

    )


# ============================================================
# LOG EXPLORER
# ============================================================

@logs_bp.route("/")
def logs_page():

    page = request.args.get(

        "page",

        1,

        type=int

    )

    try:

        query = get_filtered_events()

    except ValueError:

        return "Invalid date filter.", 400

    pagination = query.paginate(

        page=max(page, 1),

        per_page=25,

        error_out=False

    )

    event_types = [

        row[0]

        for row in db.session.query(

            LogEvent.event_type

        ).distinct().order_by(

            LogEvent.event_type

        ).all()

        if row[0]

    ]

    sources = [

        row[0]

        for row in db.session.query(

            LogEvent.source

        ).distinct().order_by(

            LogEvent.source

        ).all()

        if row[0]

    ]

    return render_template(

        "logs.html",

        events=pagination.items,

        pagination=pagination,

        filters=get_filters(),

        event_types=event_types,

        sources=sources,

        total_events=LogEvent.query.count(),

        high_risk_events=LogEvent.query.filter(

            LogEvent.risk_score >= 60

        ).count(),

        total_alerts=Alert.query.count(),

    )


# ============================================================
# DUPLICATE FILE RESPONSE
# ============================================================

def duplicate_response(filename):

    return {

        "success": True,

        "duplicate": True,

        "filename": filename,

        "events_analyzed": 0,

        "alerts_generated": 0,

        "alerts": [],

        "message": (
            "This log file has already been analyzed."
        ),

    }


# ============================================================
# LOG ANALYSIS ENGINE
# ============================================================

def process_log_file(file_path, filename):

    fingerprint = file_fingerprint(
        file_path
    )

    existing = db.session.execute(

        text("""
            SELECT fingerprint
            FROM processed_files
            WHERE fingerprint = :fingerprint
        """),

        {"fingerprint": fingerprint}

    ).first()

    if existing:

        return duplicate_response(filename)

    analysis_run = AnalysisRun(

        filename=filename,

        source_type="Auto Detection",

        status="RUNNING"

    )

    db.session.add(analysis_run)

    db.session.commit()

    try:

        events = parse_log_file(file_path)

        if not events:

            raise ValueError(
                "No security events were found."
            )

        detected_sources = sorted({

            event["source"]

            for event in events

        })

        analysis_run.source_type = (

            detected_sources[0]

            if len(detected_sources) == 1

            else "Mixed Formats"

        )

        events, detected_alerts = analyze_events(
            events
        )

        reservation = db.session.execute(

            text("""
                INSERT INTO processed_files (
                    fingerprint,
                    filename
                )
                VALUES (
                    :fingerprint,
                    :filename
                )
                ON CONFLICT(fingerprint) DO NOTHING
            """),

            {

                "fingerprint": fingerprint,

                "filename": filename

            }

        )

        if reservation.rowcount == 0:

            analysis_run.status = "COMPLETED"

            analysis_run.completed_at = utc_now()

            analysis_run.total_events = 0

            analysis_run.alerts_generated = 0

            db.session.commit()

            return duplicate_response(filename)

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

                    risk_score=event["risk_score"],

                )

            )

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

                    evidence=alert["evidence"],

                )

            )

        analysis_run.total_events = len(events)

        analysis_run.alerts_generated = len(
            detected_alerts
        )

        analysis_run.completed_at = utc_now()

        analysis_run.status = "COMPLETED"

        db.session.commit()

        return {

            "success": True,

            "duplicate": False,

            "filename": filename,

            "source_type": analysis_run.source_type,

            "events_analyzed": len(events),

            "alerts_generated": len(
                detected_alerts
            ),

            "alerts": detected_alerts,

        }

    except Exception as error:

        db.session.rollback()

        analysis_run.status = "FAILED"

        analysis_run.completed_at = utc_now()

        analysis_run.error_message = (

            str(error)[:500]

            if isinstance(error, ValueError)

            else "Log analysis failed."

        )

        db.session.commit()

        raise


# ============================================================
# ANALYZE EXISTING FILE
# ============================================================

@logs_bp.route("/analyze", methods=["POST"])
def analyze_log():

    data = request.get_json(silent=True) or {}

    if not isinstance(data, dict):

        return jsonify({

            "success": False,

            "error": "Invalid request."

        }), 400

    filename = data.get(

        "filename",

        "sample_auth.log"

    )

    if (

        not isinstance(filename, str)

        or not filename

        or filename != secure_filename(filename)

    ):

        return jsonify({

            "success": False,

            "error": "Invalid filename."

        }), 400

    if Path(filename).suffix.lower() not in ALLOWED_EXTENSIONS:

        return jsonify({

            "success": False,

            "error": "Unsupported file type."

        }), 400

    directory = Path(LOG_DIR).resolve()

    file_path = (directory / filename).resolve()

    if file_path.parent != directory:

        return jsonify({

            "success": False,

            "error": "Invalid file location."

        }), 400

    if not file_path.is_file():

        return jsonify({

            "success": False,

            "error": "Log file not found."

        }), 404

    if file_path.stat().st_size > MAX_UPLOAD_SIZE:

        return jsonify({

            "success": False,

            "error": "Maximum file size is 10 MB."

        }), 400

    try:

        return jsonify(

            process_log_file(

                file_path,

                filename

            )

        )

    except ValueError as error:

        return jsonify({

            "success": False,

            "error": str(error)

        }), 400

    except Exception:

        db.session.rollback()

        current_app.logger.exception(
            "Log analysis failed."
        )

        return jsonify({

            "success": False,

            "error": "Log analysis failed."

        }), 500


# ============================================================
# UPLOAD LOG FILE
# ============================================================

@logs_bp.route("/upload", methods=["POST"])
def upload_log():

    uploaded_file = request.files.get(
        "log_file"
    )

    def notify(**parameters):

        return redirect(

            url_for(

                "logs.logs_page",

                **parameters

            )

        )

    if not uploaded_file or not uploaded_file.filename:

        return notify(
            error="Please select a log file."
        )

    filename = secure_filename(
        uploaded_file.filename
    )

    if (

        not filename

        or Path(filename).suffix.lower()
        not in ALLOWED_EXTENSIONS

    ):

        return notify(

            error="Supported files: LOG, TXT, CSV and JSON."

        )

    content = uploaded_file.stream.read(

        MAX_UPLOAD_SIZE + 1

    )

    if not content:

        return notify(
            error="The selected file is empty."
        )

    if len(content) > MAX_UPLOAD_SIZE:

        return notify(

            error="Maximum file size is 10 MB."

        )

    unique_filename = (
        f"{uuid4().hex}_{filename}"
    )

    directory = Path(UPLOAD_DIR)

    directory.mkdir(

        parents=True,

        exist_ok=True

    )

    file_path = directory / unique_filename

    def remove_upload():

        try:

            file_path.unlink(missing_ok=True)

        except OSError:

            current_app.logger.warning(
                "Unable to remove temporary upload."
            )

    try:

        file_path.write_bytes(content)

        result = process_log_file(

            file_path,

            filename

        )

        if result.get("duplicate"):

            remove_upload()

            return notify(

                error=(
                    "Duplicate file detected. "
                    "This file has already been analyzed."
                )

            )

        return notify(

            success=(

                f"{result['source_type']} analysis completed: "

                f"{result['events_analyzed']} events, "

                f"{result['alerts_generated']} alerts."

            )

        )

    except ValueError as error:

        remove_upload()

        return notify(
            error=str(error)
        )

    except Exception:

        db.session.rollback()

        current_app.logger.exception(
            "Uploaded log analysis failed."
        )

        remove_upload()

        return notify(

            error="Unable to analyze the uploaded file."

        )


# ============================================================
# EVENT DETAILS
# ============================================================

@logs_bp.route("/event/<int:event_id>")
def event_details(event_id):

    event = LogEvent.query.get_or_404(
        event_id
    )

    result = event.to_dict()

    result["raw_log"] = event.raw_log

    return jsonify(result)


# ============================================================
# EXPORT SECURITY EVENTS
# ============================================================

@logs_bp.route("/export")
def export_logs():

    try:

        events = get_filtered_events().all()

    except ValueError:

        return "Invalid date filter.", 400

    output = io.StringIO()

    writer = csv.writer(output)

    writer.writerow([

        "ID",

        "Timestamp",

        "Source",

        "Event Type",

        "Username",

        "Source IP",

        "Level",

        "Risk Score",

        "Message",

    ])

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

    for event in events:

        writer.writerow([

            event.id,

            event.timestamp.isoformat(),

            safe_cell(event.source),

            safe_cell(event.event_type),

            safe_cell(event.username),

            safe_cell(event.source_ip),

            safe_cell(event.level),

            event.risk_score,

            safe_cell(event.message),

        ])

    return Response(

        output.getvalue(),

        mimetype="text/csv",

        headers={

            "Content-Disposition":

                "attachment; filename=cyberlens_events.csv"

        }

    )