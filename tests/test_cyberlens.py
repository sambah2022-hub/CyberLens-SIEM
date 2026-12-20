import io
import json
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import datetime, timedelta
from unittest.mock import patch

from flask import Flask

from analyzer.parser import (
    parse_log_line,
    parse_log_file,
)

from analyzer.detector import analyze_events

from analyzer.risk_score import risk_level

from analyzer.fingerprint import file_fingerprint

from routes.logs import logs_bp


# ============================================================
# ISOLATED TEST SETTINGS
# ============================================================

TEST_SETTINGS = {

    "enable_blacklist": True,

    "blacklist": ["192.0.2.90"],

    "blacklist_score": 85,

    "enable_suspicious_keywords": True,

    "keywords": ["mimikatz"],

    "keyword_score": 80,

    "enable_brute_force": True,

    "brute_force_threshold": 5,

    "brute_force_window": 10,

    "brute_force_score": 90,

    "enable_account_creation": True,

    "account_creation_score": 65,

    "enable_credential_dumping": True,

    "credential_dumping_score": 95,

    "enable_powershell_detection": True,

    "powershell_score": 85,

    "critical_threshold": 80,

    "high_threshold": 60,

    "medium_threshold": 30,

}


# ============================================================
# TEST HELPERS
# ============================================================

def run_detection(events):

    with patch(
        "analyzer.detector.load_settings",
        return_value=TEST_SETTINGS
    ):

        with patch(
            "analyzer.detector.correlate_events",
            return_value=[]
        ):

            return analyze_events(events)


def web_event(
    path,
    status,
    ip="192.0.2.20",
    seconds=0
):

    timestamp = datetime(
        2026, 12, 18, 10, 0, 0
    ) + timedelta(
        seconds=seconds
    )

    formatted_time = timestamp.strftime(
        "%d/%b/%Y:%H:%M:%S"
    )

    line = (

        f'{ip} - - '

        f'[{formatted_time} +0530] '

        f'"GET {path} HTTP/1.1" '

        f'{status} 100'

    )

    return parse_log_line(line)


# ============================================================
# LOG PARSER TESTS
# ============================================================

class TestLogParser(unittest.TestCase):

    def setUp(self):

        self.directory = TemporaryDirectory()

        self.addCleanup(
            self.directory.cleanup
        )

        self.path = Path(
            self.directory.name
        )

    def create_file(
        self,
        filename,
        content
    ):

        file_path = self.path / filename

        file_path.write_text(
            content,
            encoding="utf-8"
        )

        return file_path

    def test_linux_authentication(self):

        event = parse_log_line(

            "Dec 18 10:00:00 server sshd[1234]: "
            "Failed password for invalid user admin "
            "from 192.0.2.10 port 22"

        )

        self.assertEqual(
            event["event_type"],
            "FAILED_LOGIN"
        )

        self.assertEqual(
            event["source_ip"],
            "192.0.2.10"
        )

        self.assertEqual(
            event["username"],
            "admin"
        )

    def test_web_access_log(self):

        event = web_event(
            "/dashboard",
            403
        )

        self.assertEqual(

            event["source"],

            "Web Access (Apache/Nginx)"

        )

        self.assertEqual(

            event["event_type"],

            "HTTP_FORBIDDEN"

        )

    def test_windows_csv(self):

        content = (

            "TimeCreated,EventID,TargetUserName,"
            "IpAddress,Message\n"

            "2026-12-18T10:00:00,4625,admin,"
            "192.0.2.15,Failed login\n"

            "2026-12-18T10:01:00,4624,samba,"
            "192.0.2.16,Successful login\n"

        )

        file_path = self.create_file(
            "windows.csv",
            content
        )

        events = parse_log_file(
            file_path
        )

        self.assertEqual(
            len(events),
            2
        )

        self.assertEqual(

            events[0]["source"],

            "Windows Security"

        )

        self.assertEqual(

            events[0]["event_type"],

            "FAILED_LOGIN"

        )

        self.assertEqual(

            events[1]["event_type"],

            "SUCCESSFUL_LOGIN"

        )

    def test_structured_json(self):

        content = json.dumps([

            {

                "timestamp":
                    "2026-12-18T10:00:00",

                "username": "samba",

                "source_ip": "192.0.2.50",

                "event_type": "LOGIN_FAILED",

                "message": "Failed login",

            }

        ])

        file_path = self.create_file(
            "security.json",
            content
        )

        events = parse_log_file(
            file_path
        )

        self.assertEqual(
            len(events),
            1
        )

        self.assertEqual(

            events[0]["source"],

            "Structured JSON"

        )

        self.assertEqual(

            events[0]["event_type"],

            "FAILED_LOGIN"

        )

    def test_invalid_json_rejected(self):

        file_path = self.create_file(

            "invalid.json",

            '{"events":'

        )

        with self.assertRaises(ValueError):

            parse_log_file(file_path)

    def test_unrecognized_file_rejected(self):

        file_path = self.create_file(

            "invalid.txt",

            "This is not a recognized security log."

        )

        with self.assertRaises(ValueError):

            parse_log_file(file_path)

    def test_missing_timestamp_marked(self):

        event = parse_log_line(

            "Failed login from 192.0.2.15"

        )

        self.assertTrue(

            event["timestamp_inferred"]

        )

    def test_file_size_limit(self):

        file_path = self.create_file(

            "large.log",

            "x" * 100

        )

        with patch(
            "analyzer.format_detector.MAX_UPLOAD_SIZE",
            50
        ):

            with self.assertRaises(ValueError):

                parse_log_file(file_path)


# ============================================================
# THREAT DETECTION TESTS
# ============================================================

class TestThreatDetection(unittest.TestCase):

    def test_web_threat_detection(self):

        events = [

            web_event("/home", 200),

            web_event(

                "/demo?q=UNION%20SELECT",

                403,

                seconds=1

            ),

            web_event(

                "/demo?q=%3Cscript%3E",

                403,

                seconds=2

            ),

            web_event(

                "/demo?file=..%2Fsample.txt",

                403,

                seconds=3

            ),

        ]

        for index in range(5):

            events.append(

                web_event(

                    "/private",

                    401,

                    ip="192.0.2.21",

                    seconds=index

                )

            )

        for index in range(8):

            events.append(

                web_event(

                    f"/missing{index}",

                    404,

                    ip="192.0.2.22",

                    seconds=index

                )

            )

        results, alerts = run_detection(
            events
        )

        detected_types = {

            alert["alert_type"]

            for alert in alerts

        }

        expected_types = {

            "SQL_INJECTION",

            "XSS_ATTEMPT",

            "DIRECTORY_TRAVERSAL",

            "HTTP_ACCESS_BURST",

            "WEB_RECONNAISSANCE",

        }

        self.assertEqual(

            detected_types,

            expected_types

        )

        self.assertEqual(

            results[0]["risk_score"],

            0

        )

        self.assertEqual(
            len(alerts),
            5
        )

    def test_normal_web_request(self):

        events = [

            web_event("/home", 200),

            web_event("/contact", 200),

            web_event("/products", 200),

        ]

        events, alerts = run_detection(
            events
        )

        self.assertEqual(
            len(alerts),
            0
        )

        self.assertTrue(

            all(
                event["risk_score"] == 0
                for event in events
            )

        )

    def test_repeated_same_missing_path(self):

        events = [

            web_event(

                "/same-missing-page",

                404,

                seconds=index

            )

            for index in range(10)

        ]

        _, alerts = run_detection(
            events
        )

        self.assertFalse(

            any(

                alert["alert_type"]
                == "WEB_RECONNAISSANCE"

                for alert in alerts

            )

        )

    def test_access_denials_outside_window(self):

        events = [

            web_event(

                "/private",

                401,

                seconds=index * 400

            )

            for index in range(5)

        ]

        _, alerts = run_detection(
            events
        )

        self.assertFalse(

            any(

                alert["alert_type"]
                == "HTTP_ACCESS_BURST"

                for alert in alerts

            )

        )

    def test_brute_force_and_blacklist(self):

        events = []

        for index in range(5):

            event = parse_log_line(

                f"Dec 18 10:00:0{index} "
                f"server sshd[1234]: "
                f"Failed password for root "
                f"from 192.0.2.90 port 22"

            )

            events.append(event)

        _, alerts = run_detection(
            events
        )

        detected_types = {

            alert["alert_type"]

            for alert in alerts

        }

        self.assertIn(
            "BRUTE_FORCE",
            detected_types
        )

        self.assertIn(
            "BLACKLISTED_IP",
            detected_types
        )

    def test_risk_classification(self):

        cases = [

            (0, "INFO"),

            (15, "LOW"),

            (30, "MEDIUM"),

            (60, "HIGH"),

            (80, "CRITICAL"),

        ]

        for score, expected in cases:

            with self.subTest(score=score):

                self.assertEqual(

                    risk_level(
                        score,
                        TEST_SETTINGS
                    ),

                    expected

                )


# ============================================================
# FINGERPRINT TEST
# ============================================================

class TestFingerprint(unittest.TestCase):

    def test_file_fingerprint(self):

        with TemporaryDirectory() as directory:

            first = Path(directory) / "first.log"

            second = Path(directory) / "second.log"

            first.write_text(
                "Test security event",
                encoding="utf-8"
            )

            second.write_text(
                "Test security event",
                encoding="utf-8"
            )

            first_hash = file_fingerprint(
                first
            )

            second_hash = file_fingerprint(
                second
            )

            self.assertEqual(

                first_hash,

                second_hash

            )

            second.write_text(

                "Modified security event",

                encoding="utf-8"

            )

            self.assertNotEqual(

                first_hash,

                file_fingerprint(second)

            )


# ============================================================
# UPLOAD SECURITY TESTS
# ============================================================

class TestUploadSecurity(unittest.TestCase):

    def setUp(self):

        self.directory = TemporaryDirectory()

        self.addCleanup(
            self.directory.cleanup
        )

        self.upload_path = Path(
            self.directory.name
        )

        app = Flask(__name__)

        app.config["TESTING"] = True

        app.register_blueprint(logs_bp)

        self.client = app.test_client()

    def test_path_traversal_rejected(self):

        response = self.client.post(

            "/logs/analyze",

            json={
                "filename": "../sample_auth.log"
            }

        )

        self.assertEqual(
            response.status_code,
            400
        )

    def test_unsupported_extension_rejected(self):

        response = self.client.post(

            "/logs/upload",

            data={

                "log_file": (

                    io.BytesIO(b"test content"),

                    "sample.exe"

                )

            },

            content_type="multipart/form-data"

        )

        self.assertEqual(
            response.status_code,
            302
        )

        self.assertIn(

            "error=",

            response.headers["Location"]

        )

    def test_empty_upload_rejected(self):

        response = self.client.post(

            "/logs/upload",

            data={

                "log_file": (

                    io.BytesIO(b""),

                    "empty.log"

                )

            },

            content_type="multipart/form-data"

        )

        self.assertEqual(
            response.status_code,
            302
        )

        self.assertIn(

            "error=",

            response.headers["Location"]

        )

    def test_oversized_upload_rejected(self):

        with patch(

            "routes.logs.MAX_UPLOAD_SIZE",

            16

        ):

            response = self.client.post(

                "/logs/upload",

                data={

                    "log_file": (

                        io.BytesIO(b"x" * 17),

                        "large.log"

                    )

                },

                content_type="multipart/form-data"

            )

        self.assertEqual(
            response.status_code,
            302
        )

        self.assertIn(

            "error=",

            response.headers["Location"]

        )

    def test_valid_upload(self):

        result = {

            "success": True,

            "duplicate": False,

            "source_type": "Linux Auth",

            "events_analyzed": 1,

            "alerts_generated": 0,

        }

        with patch(
            "routes.logs.UPLOAD_DIR",
            self.upload_path
        ):

            with patch(
                "routes.logs.process_log_file",
                return_value=result
            ) as processor:

                response = self.client.post(

                    "/logs/upload",

                    data={

                        "log_file": (

                            io.BytesIO(
                                b"Test security event"
                            ),

                            "sample.log"

                        )

                    },

                    content_type="multipart/form-data"

                )

        self.assertEqual(
            response.status_code,
            302
        )

        self.assertIn(

            "success=",

            response.headers["Location"]

        )

        processor.assert_called_once()

        self.assertEqual(

            len(list(self.upload_path.iterdir())),

            1

        )

    def test_duplicate_upload_cleanup(self):

        result = {

            "success": True,

            "duplicate": True,

            "events_analyzed": 0,

            "alerts_generated": 0,

        }

        with patch(
            "routes.logs.UPLOAD_DIR",
            self.upload_path
        ):

            with patch(
                "routes.logs.process_log_file",
                return_value=result
            ):

                response = self.client.post(

                    "/logs/upload",

                    data={

                        "log_file": (

                            io.BytesIO(
                                b"Duplicate event"
                            ),

                            "duplicate.log"

                        )

                    },

                    content_type="multipart/form-data"

                )

        self.assertEqual(
            response.status_code,
            302
        )

        self.assertIn(

            "error=",

            response.headers["Location"]

        )

        self.assertEqual(

            len(list(self.upload_path.iterdir())),

            0

        )


# ============================================================
# RUN ALL TESTS
# ============================================================

if __name__ == "__main__":

    unittest.main(verbosity=2)