import logging

from datetime import datetime, timezone
from pathlib import Path
from threading import Thread, Event, RLock

from config import LOG_DIR

from monitoring.collector import LogCollector

from monitoring.ingestion import ingest_monitoring_batch

from database.database import db


logger = logging.getLogger(__name__)


class MonitoringService:

    def __init__(self):

        self.app = None

        self.collector = None

        self.thread = None

        self.stop_event = Event()

        self.lock = RLock()

        self.poll_interval = 2

        self.status = "STOPPED"

        self.source_path = None

        self.started_at = None

        self.last_activity = None

        self.last_error = None

        self.total_events = 0

        self.total_alerts = 0

        self.total_batches = 0

        self.duplicate_batches = 0


    # ========================================================
    # INITIALIZE FLASK APPLICATION
    # ========================================================

    def init_app(self, app):

        self.app = app


    # ========================================================
    # VALIDATE MONITORING SOURCE
    # ========================================================

    def validate_source(self, file_path):

        root = Path(LOG_DIR).resolve()

        path = Path(file_path).resolve()

        if path.parent != root:

            raise ValueError(

                "Monitoring sources must be inside "
                "the CyberLens logs directory."

            )

        if path.suffix.lower() not in {".log", ".txt"}:

            raise ValueError(
                "Unsupported monitoring file type."
            )

        if not path.is_file():

            raise FileNotFoundError(
                "Monitoring source does not exist."
            )

        return path


    # ========================================================
    # START BACKGROUND MONITORING
    # ========================================================

    def start(
        self,
        file_path,
        poll_interval=2,
        start_from_end=True
    ):

        with self.lock:

            if self.app is None:

                raise RuntimeError(
                    "Monitoring service is not initialized."
                )

            if self.thread and self.thread.is_alive():

                raise RuntimeError(
                    "Monitoring is already running."
                )

            if not 1 <= poll_interval <= 60:

                raise ValueError(
                    "Polling interval must be between "
                    "1 and 60 seconds."
                )

            path = self.validate_source(
                file_path
            )

            self.collector = LogCollector(

                path,

                start_from_end=start_from_end

            )

            self.collector.initialize()

            self.source_path = str(path)

            self.poll_interval = poll_interval

            self.stop_event.clear()

            self.status = "RUNNING"

            self.started_at = datetime.now(
                timezone.utc
            ).isoformat()

            self.last_activity = None

            self.last_error = None

            self.total_events = 0

            self.total_alerts = 0

            self.total_batches = 0

            self.duplicate_batches = 0

            self.thread = Thread(

                target=self.run,

                name="CyberLensMonitor",

                daemon=True

            )

            self.thread.start()

            print(
                f"[CyberLens Monitor] Started: {path.name}"
            )

            return self.get_status()


    # ========================================================
    # CONTINUOUS MONITORING LOOP
    # ========================================================

    def run(self):

        try:

            while not self.stop_event.is_set():

                try:

                    batch = self.collector.collect()

                    if (

                        batch["end_position"]

                        > batch["start_position"]

                    ):

                        with self.app.app_context():

                            try:

                                result = ingest_monitoring_batch(

                                    self.source_path,

                                    batch

                                )

                            finally:

                                db.session.remove()

                        # Advance checkpoint only after
                        # successful database processing

                        self.collector.acknowledge(
                            batch
                        )

                        with self.lock:

                            self.total_events += result[
                                "events_analyzed"
                            ]

                            self.total_alerts += result[
                                "alerts_generated"
                            ]

                            if result["duplicate"]:

                                self.duplicate_batches += 1

                            elif batch["lines"]:

                                self.total_batches += 1

                            self.last_activity = datetime.now(

                                timezone.utc

                            ).isoformat()

                        print(

                            "[CyberLens Monitor] "

                            f"Events: {result['events_analyzed']} | "

                            f"Alerts: {result['alerts_generated']}"

                        )

                    with self.lock:

                        if not self.stop_event.is_set():

                            self.status = "RUNNING"

                        self.last_error = None

                except Exception as error:

                    logger.exception(
                        "Monitoring operation failed."
                    )

                    with self.lock:

                        self.status = "ERROR"

                        self.last_error = str(error)

                # Wait without blocking application requests

                self.stop_event.wait(
                    self.poll_interval
                )

        finally:

            with self.lock:

                self.status = "STOPPED"

            print(
                "[CyberLens Monitor] Stopped."
            )


    # ========================================================
    # STOP BACKGROUND MONITORING
    # ========================================================

    def stop(self):

        with self.lock:

            thread = self.thread

            if not thread or not thread.is_alive():

                self.status = "STOPPED"

                return self.get_status()

            self.status = "STOPPING"

            self.stop_event.set()

        if thread.is_alive():

            thread.join(timeout=10)

        with self.lock:

            if not thread.is_alive():

                self.status = "STOPPED"

            return self.get_status()


    # ========================================================
    # MONITORING SERVICE STATUS
    # ========================================================

    def get_status(self):

        with self.lock:

            return {

                "status": self.status,

                "running": bool(

                    self.thread

                    and self.thread.is_alive()

                ),

                "source": (

                    Path(self.source_path).name

                    if self.source_path

                    else None

                ),

                "poll_interval": self.poll_interval,

                "started_at": self.started_at,

                "last_activity": self.last_activity,

                "last_error": self.last_error,

                "events_collected": self.total_events,

                "alerts_generated": self.total_alerts,

                "batches_processed": self.total_batches,

                "duplicate_batches": self.duplicate_batches

            }


# ============================================================
# GLOBAL MONITORING SERVICE
# ============================================================

monitoring_service = MonitoringService()