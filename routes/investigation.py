from flask import (
    Blueprint,
    jsonify,
    render_template,
    request
)

from database.models import Alert

from analyzer.investigation import generate_investigation


investigation_bp = Blueprint(

    "investigation",

    __name__,

    url_prefix="/investigation"

)


# ============================================================
# INVESTIGATION PAGE
# ============================================================

@investigation_bp.route("/<int:alert_id>")
def investigation_page(alert_id):

    alert = Alert.query.get_or_404(alert_id)

    return render_template(

        "investigation.html",

        alert=alert

    )


# ============================================================
# INVESTIGATION DATA API
# ============================================================

@investigation_bp.route("/<int:alert_id>/data")
def investigation_data(alert_id):

    alert = Alert.query.get_or_404(alert_id)

    minutes = request.args.get(

        "minutes",

        60,

        type=int

    )

    try:

        result = generate_investigation(

            alert,

            minutes

        )

        return jsonify(result)

    except ValueError as error:

        return jsonify({

            "success": False,

            "error": str(error)

        }), 400