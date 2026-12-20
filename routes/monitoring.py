from pathlib import Path

from flask import (
    Blueprint,
    render_template,
    jsonify,
    request
)

from config import LOG_DIR

from monitoring.service import monitoring_service

from monitoring.checkpoints import get_checkpoint


monitoring_bp = Blueprint(
    "monitoring",
    __name__,
    url_prefix="/monitoring"
)


ALLOWED_EXTENSIONS = {
    ".log",
    ".txt"
}


# ============================================================
# AVAILABLE MONITORING SOURCES
# ============================================================

def get_available_sources():

    sources = []

    root = Path(LOG_DIR).resolve()

    root.mkdir(
        parents=True,
        exist_ok=True
    )

    for file_path in sorted(root.iterdir()):

        if not file_path.is_file():
            continue

        if file_path.is_symlink():
            continue

        if file_path.suffix.lower() not in ALLOWED_EXTENSIONS:
            continue

        if file_path.resolve().parent != root:
            continue

        try:

            checkpoint = get_checkpoint(file_path)

            sources.append({

                "filename": file_path.name,

                "size": file_path.stat().st_size,

                "has_checkpoint": checkpoint is not None,

                "checkpoint_position": (
                    checkpoint.get("position", 0)
                    if checkpoint
                    else 0
                )

            })

        except OSError:

            continue

    return sources


# ============================================================
# MONITORING DASHBOARD
# ============================================================

@monitoring_bp.route("/")
def monitoring_page():

    return render_template(
        "monitoring.html"
    )


# ============================================================
# AVAILABLE SOURCES API
# ============================================================

@monitoring_bp.route("/sources")
def monitoring_sources():

    return jsonify({

        "success": True,

        "sources": get_available_sources()

    })


# ============================================================
# MONITORING STATUS API
# ============================================================

@monitoring_bp.route("/status")
def monitoring_status():

    return jsonify(
        monitoring_service.get_status()
    )


# ============================================================
# START MONITORING
# ============================================================

@monitoring_bp.route(
    "/start",
    methods=["POST"]
)
def start_monitoring():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):

        return jsonify({

            "success": False,

            "error": "Invalid request data."

        }), 400

    filename = data.get("filename")

    interval = data.get("interval", 2)

    start_from_end = data.get(
        "start_from_end",
        True
    )

    if not isinstance(filename, str) or not filename:

        return jsonify({

            "success": False,

            "error": "Select a valid monitoring source."

        }), 400

    if Path(filename).name != filename:

        return jsonify({

            "success": False,

            "error": "Invalid source filename."

        }), 400

    if type(interval) is not int or not 1 <= interval <= 60:

        return jsonify({

            "success": False,

            "error": "Polling interval must be between 1 and 60 seconds."

        }), 400

    if type(start_from_end) is not bool:

        return jsonify({

            "success": False,

            "error": "Invalid collection mode."

        }), 400

    try:

        root = Path(LOG_DIR).resolve()

        source_path = root / filename

        if source_path.is_symlink():

            raise ValueError(
                "Symbolic links are not supported."
            )

        if source_path.resolve().parent != root:

            raise ValueError(
                "Invalid monitoring source."
            )

        status = monitoring_service.start(

            file_path=source_path,

            poll_interval=interval,

            start_from_end=start_from_end

        )

        return jsonify({

            "success": True,

            "message": "Live monitoring started successfully.",

            "monitoring": status

        })

    except (ValueError, FileNotFoundError) as error:

        return jsonify({

            "success": False,

            "error": str(error)

        }), 400

    except RuntimeError as error:

        return jsonify({

            "success": False,

            "error": str(error)

        }), 409

    except Exception:

        return jsonify({

            "success": False,

            "error": "Unable to start monitoring."

        }), 500


# ============================================================
# STOP MONITORING
# ============================================================

@monitoring_bp.route(
    "/stop",
    methods=["POST"]
)
def stop_monitoring():

    status = monitoring_service.stop()

    return jsonify({

        "success": True,

        "message": (
            "Monitoring is stopping."
            if status["running"]
            else "Monitoring stopped successfully."
        ),

        "monitoring": status

    })