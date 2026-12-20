from sqlalchemy import text
from database.database import db


def run_migrations():

    with db.engine.begin() as connection:

        connection.execute(text("""
            CREATE TABLE IF NOT EXISTS processed_files (
                fingerprint VARCHAR(64) PRIMARY KEY,
                filename VARCHAR(255) NOT NULL,
                processed_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """))

        connection.execute(text("""
            CREATE TABLE IF NOT EXISTS monitoring_batches (
                fingerprint VARCHAR(64) PRIMARY KEY,
                source_path TEXT NOT NULL,
                start_position INTEGER NOT NULL,
                end_position INTEGER NOT NULL,
                events_count INTEGER DEFAULT 0,
                alerts_count INTEGER DEFAULT 0,
                processed_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """))

        connection.execute(text("""
            CREATE TABLE IF NOT EXISTS monitoring_event_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_path TEXT NOT NULL,
                event_timestamp DATETIME NOT NULL,
                event_data TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """))

        connection.execute(text("""
            CREATE TABLE IF NOT EXISTS monitoring_alert_registry (
                fingerprint VARCHAR(64) PRIMARY KEY,
                source_path TEXT NOT NULL,
                alert_type VARCHAR(100) NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """))

        connection.execute(text("""
            CREATE INDEX IF NOT EXISTS idx_monitoring_event_history
            ON monitoring_event_history (
                source_path,
                event_timestamp
            )
        """))

        connection.execute(text("""
            CREATE INDEX IF NOT EXISTS idx_monitoring_alert_registry
            ON monitoring_alert_registry (
                source_path,
                alert_type
            )
        """))

    print("[CyberLens] Database migration completed.")