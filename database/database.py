from flask_sqlalchemy import SQLAlchemy

# ============================================================
# CyberLens SIEM - Database Configuration
# ============================================================

# Main SQLAlchemy database object
db = SQLAlchemy()


def init_database(app):
    """
    Initialize SQLAlchemy with the Flask application.
    """
    db.init_app(app)


def create_database(app):
    """
    Create all database tables.
    """
    with app.app_context():
        db.create_all()