import atexit
import argparse

from pathlib import Path

from flask import Flask, jsonify

from config import (
    APP_NAME,
    APP_VERSION,
    DEBUG,
    SECRET_KEY,
    SQLALCHEMY_DATABASE_URI,
    SQLALCHEMY_TRACK_MODIFICATIONS,
    MAX_CONTENT_LENGTH,
    LOG_DIR
)

from database.database import (
    init_database,
    create_database
)

from database.migration import run_migrations

from monitoring.service import monitoring_service


BASE_DIR = Path(__file__).resolve().parent

TEMPLATE_DIR = BASE_DIR / "templates"

STATIC_DIR = BASE_DIR / "static"


# ============================================================
# APPLICATION FACTORY
# ============================================================

def create_app():

    app = Flask(

        __name__,

        template_folder=str(TEMPLATE_DIR),

        static_folder=str(STATIC_DIR)

    )

    app.config.update(

        SECRET_KEY=SECRET_KEY,

        SQLALCHEMY_DATABASE_URI=(
            SQLALCHEMY_DATABASE_URI
        ),

        SQLALCHEMY_TRACK_MODIFICATIONS=(
            SQLALCHEMY_TRACK_MODIFICATIONS
        ),

        MAX_CONTENT_LENGTH=MAX_CONTENT_LENGTH

    )

    # Initialize database

    init_database(app)

    from database import (
        LogEvent,
        Alert,
        AnalysisRun
    )

    create_database(app)

    with app.app_context():

        run_migrations()

    # Register application blueprints

    from routes.dashboard import dashboard_bp

    from routes.logs import logs_bp

    from routes.alerts import alerts_bp

    from routes.reports import reports_bp

    from routes.settings import settings_bp

    from routes.investigation import investigation_bp

    from routes.monitoring import monitoring_bp

    from routes.live_dashboard import live_dashboard_bp

    app.register_blueprint(dashboard_bp)

    app.register_blueprint(logs_bp)

    app.register_blueprint(alerts_bp)

    app.register_blueprint(reports_bp)

    app.register_blueprint(settings_bp)

    app.register_blueprint(investigation_bp)

    app.register_blueprint(monitoring_bp)

    app.register_blueprint(live_dashboard_bp)

    # Initialize monitoring service

    monitoring_service.init_app(app)

    # Global template variables

    @app.context_processor
    def inject_application_data():

        return {

            "app_name": APP_NAME,

            "app_version": APP_VERSION

        }

    # Application health endpoint

    @app.route("/health")
    def health():

        return jsonify({

            "application": APP_NAME,

            "version": APP_VERSION,

            "status": "online"

        })

    # Application API

    @app.route("/api")
    def api_info():

        return jsonify({

            "name": APP_NAME,

            "version": APP_VERSION,

            "status": "online",

            "message": "CyberLens SIEM API is running."

        })

    # Preserve previous monitoring status endpoint

    @app.route("/api/monitoring/status")
    def monitoring_status():

        return jsonify(
            monitoring_service.get_status()
        )

    return app


app = create_app()


# ============================================================
# APPLICATION SHUTDOWN
# ============================================================

@atexit.register
def shutdown_monitoring():

    monitoring_service.stop()


# ============================================================
# APPLICATION ENTRY POINT
# ============================================================

if __name__ == "__main__":

    parser = argparse.ArgumentParser(

        description="CyberLens SIEM"

    )

    parser.add_argument(

        "--monitor",

        action="store_true",

        help="Enable background log monitoring"

    )

    parser.add_argument(

        "--source",

        default="live_auth.log",

        help="Log filename inside the logs directory"

    )

    parser.add_argument(

        "--interval",

        type=int,

        default=2,

        help="Monitoring interval in seconds"

    )

    args = parser.parse_args()

    print("=" * 60)

    print("CyberLens SIEM")

    print("Intelligent Security Log Analysis & Threat Detection")

    print("=" * 60)

    print(f"Version : {APP_VERSION}")

    print("Status  : ONLINE")

    print("URL     : http://127.0.0.1:5000")

    print("Monitor : http://127.0.0.1:5000/monitoring/")

    print("=" * 60)

    if args.monitor:

        try:

            monitoring_service.start(

                file_path=LOG_DIR / args.source,

                poll_interval=args.interval,

                start_from_end=True

            )

        except Exception as error:

            print(

                f"[CyberLens Monitor] Startup failed: {error}"

            )

            raise SystemExit(1)

    try:

        app.run(

            host="127.0.0.1",

            port=5000,

            debug=DEBUG,

            use_reloader=False

        )

    finally:

        monitoring_service.stop()