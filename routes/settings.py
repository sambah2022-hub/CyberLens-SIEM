from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for
)

from analyzer.settings_manager import (
    load_settings,
    save_settings,
    reset_settings,
    BOOLEAN_FIELDS,
    NUMERIC_LIMITS
)

from config import (
    APP_NAME,
    APP_VERSION,
    DATABASE_PATH
)

from database.models import (
    LogEvent,
    Alert,
    AnalysisRun
)


settings_bp = Blueprint(
    "settings",
    __name__,
    url_prefix="/settings"
)


# ============================================================
# SYSTEM SETTINGS PAGE
# ============================================================

@settings_bp.route("/")
def settings_page():

    settings = load_settings()

    database_size = (

        round(
            DATABASE_PATH.stat().st_size / 1024,
            2
        )

        if DATABASE_PATH.exists()

        else 0

    )

    system = {

        "name": APP_NAME,

        "version": APP_VERSION,

        "database": "SQLite",

        "database_size": database_size,

        "events": LogEvent.query.count(),

        "alerts": Alert.query.count(),

        "analysis_runs": AnalysisRun.query.count(),

        "active_rules": sum(

            settings[key]

            for key in BOOLEAN_FIELDS

        ),

        "total_rules": len(BOOLEAN_FIELDS)

    }

    return render_template(

        "settings.html",

        settings=settings,

        system=system

    )


# ============================================================
# SAVE SYSTEM SETTINGS
# ============================================================

@settings_bp.route(
    "/save",
    methods=["POST"]
)
def update_settings():

    try:

        settings = load_settings()

        # Detection switches

        for key in BOOLEAN_FIELDS:

            settings[key] = (
                key in request.form
            )

        # Detection thresholds and risk scores

        for key in NUMERIC_LIMITS:

            settings[key] = int(
                request.form.get(key, "")
            )

        # IP watchlist

        settings["blacklist"] = [

            line.strip()

            for line in request.form.get(
                "blacklist", ""
            ).splitlines()

            if line.strip()

        ]

        # Suspicious keywords

        settings["keywords"] = [

            line.strip()

            for line in request.form.get(
                "keywords", ""
            ).splitlines()

            if line.strip()

        ]

        save_settings(settings)

        return redirect(

            url_for(

                "settings.settings_page",

                success=(
                    "Detection settings saved successfully."
                )

            )

        )

    except (ValueError, OSError) as error:

        return redirect(

            url_for(

                "settings.settings_page",

                error=str(error)

            )

        )


# ============================================================
# RESTORE DEFAULT SETTINGS
# ============================================================

@settings_bp.route(
    "/reset",
    methods=["POST"]
)
def restore_defaults():

    try:

        reset_settings()

        return redirect(

            url_for(

                "settings.settings_page",

                success=(
                    "Default settings restored successfully."
                )

            )

        )

    except (ValueError, OSError) as error:

        return redirect(

            url_for(

                "settings.settings_page",

                error=str(error)

            )

        )