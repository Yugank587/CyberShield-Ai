import io
import os
import queue
import unittest
from types import SimpleNamespace
from unittest.mock import patch


os.environ["APP_ENV"] = "testing"
os.environ["SECRET_KEY"] = "test-only-cybershield-secret"
os.environ["DATABASE_URL"] = "sqlite://"

import app as app_module
from extensions import db


class AppRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app_module.app.config.update(
            TESTING=True,
            WTF_CSRF_ENABLED=False,
            SESSION_COOKIE_SECURE=False
        )

    @classmethod
    def tearDownClass(cls):
        with app_module.app.app_context():
            db.session.remove()
            db.engine.dispose()

    def setUp(self):
        with app_module.app.app_context():
            db.session.remove()
            db.drop_all()
            db.create_all()

            self.user = app_module.User(
                username="test-user",
                email="test@example.com"
            )
            self.user.set_password("correct horse battery staple")
            db.session.add(self.user)
            db.session.commit()
            self.user_id = self.user.id

        self.client = app_module.app.test_client()

    def tearDown(self):
        with app_module.app.app_context():
            db.session.remove()

    def login(self):
        return self.client.post(
            "/login",
            data={
                "identity": "test-user",
                "password": "correct horse battery staple"
            }
        )

    def post_mock_higher_score_analysis(self, alerts_enabled):
        result = {
            "total_records": 5,
            "threats_detected": 5,
            "below_review_threshold": 0,
            "benign_records": 0,
            "higher_score_candidates": 1,
            "review_score_threshold": 0.20,
            "higher_score_threshold": 0.65,
            "skipped_records": 0,
            "attack_breakdown": [
                {
                    "attack_type": "DDoS",
                    "count": 2,
                    "higher_score_count": 1,
                    "percentage": 40.0,
                    "average_confidence": 70.0,
                    "flow_samples": []
                },
                {
                    "attack_type": "PortScan",
                    "count": 3,
                    "higher_score_count": 0,
                    "percentage": 60.0,
                    "average_confidence": 30.0,
                    "flow_samples": []
                }
            ],
            "threat_records": [],
            "average_confidence": 38.0,
            "records_displayed": 0,
            "records_limit": 1000
        }
        with (
            patch.object(
                app_module,
                "analyze_uploaded_file",
                return_value=result
            ),
            patch.object(
                app_module,
                "MODEL_ALERTS_ENABLED",
                alerts_enabled
            )
        ):
            return self.client.post(
                "/analysis",
                data={
                    "dataset": (
                        io.BytesIO(b"mocked flow data"),
                        "flows.csv"
                    )
                },
                content_type="multipart/form-data",
                follow_redirects=True
            )

    def test_password_is_hashed_and_login_succeeds(self):
        with app_module.app.app_context():
            user = db.session.get(app_module.User, self.user_id)
            self.assertNotEqual(
                user.password_hash,
                "correct horse battery staple"
            )
            self.assertTrue(
                user.check_password("correct horse battery staple")
            )

        response = self.login()
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/"))

    def test_login_rejects_external_and_encoded_open_redirects(self):
        for target in (
            "https://attacker.example",
            "//attacker.example",
            "/%2f%2fattacker.example",
            "/%5c%5cattacker.example",
            "/%252f%252fattacker.example"
        ):
            with self.subTest(target=target):
                response = self.client.post(
                    "/login",
                    query_string={"next": target},
                    data={
                        "identity": "test-user",
                        "password": "correct horse battery staple"
                    }
                )
                self.assertEqual(response.status_code, 302)
                self.assertNotIn("attacker.example", response.headers["Location"])

    def test_login_allows_same_site_redirect(self):
        response = self.client.post(
            "/login",
            query_string={"next": "/analysis"},
            data={
                "identity": "test-user",
                "password": "correct horse battery staple"
            }
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/analysis"))

    def test_security_headers_are_set(self):
        response = self.client.get("/health")
        self.assertEqual(
            response.headers["X-Content-Type-Options"],
            "nosniff"
        )
        self.assertEqual(
            response.headers["X-Frame-Options"],
            "SAMEORIGIN"
        )
        self.assertEqual(
            response.headers["Referrer-Policy"],
            "strict-origin-when-cross-origin"
        )
        self.assertNotIn(
            app_module.BASE_DIR.as_posix(),
            response.get_data(as_text=True)
        )

    def test_alerts_cannot_be_resolved_by_another_user(self):
        with app_module.app.app_context():
            alert = app_module.Alert(
                title="Private test alert",
                user_id=self.user_id
            )
            other_user = app_module.User(
                username="other-user",
                email="other@example.com"
            )
            other_user.set_password("another correct password")
            db.session.add_all([alert, other_user])
            db.session.commit()
            alert_id = alert.id
            other_user_id = other_user.id

        self.client.post(
            "/login",
            data={
                "identity": "other-user",
                "password": "another correct password"
            }
        )
        response = self.client.post(
            f"/alerts/{alert_id}/resolve"
        )
        self.assertEqual(response.status_code, 404)

        with app_module.app.app_context():
            alert = db.session.get(app_module.Alert, alert_id)
            self.assertEqual(alert.status, "open")

    def test_invalid_capture_adapter_is_rejected(self):
        self.login()
        with (
            patch.object(
                app_module,
                "get_capture_backend_error",
                return_value=None
            ),
            patch.object(
                app_module,
                "get_capture_interfaces",
                return_value=[{"value": "wifi0", "label": "Wi-Fi"}]
            )
        ):
            response = self.client.post(
                "/monitor/start",
                json={"interface": "not-an-adapter"}
            )

        self.assertEqual(response.status_code, 400)
        self.assertIn("not available", response.json["message"])

    def test_monitor_reports_capture_thread_failure(self):
        self.login()
        failed_sniffer = SimpleNamespace(
            running=False,
            thread=None,
            exception=RuntimeError("capture permission denied")
        )

        with app_module.app.app_context():
            app_module.LIVE_MONITOR_STATE[self.user_id] = {
                **app_module.get_live_monitor_state(self.user_id),
                "running": True
            }
            app_module.LIVE_MONITOR_RUNTIME[self.user_id] = failed_sniffer

        response = self.client.get("/api/monitor/status")
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json["monitor"]["running"])
        self.assertIn(
            "capture permission denied",
            response.json["monitor"]["message"]
        )

        with app_module.app.app_context():
            self.assertNotIn(
                self.user_id,
                app_module.LIVE_MONITOR_RUNTIME
            )
            app_module.LIVE_MONITOR_STATE.pop(self.user_id, None)

    def test_monitor_reports_stop_failure(self):
        self.login()
        with app_module.app.app_context():
            state = app_module.get_live_monitor_state(self.user_id)
            state["running"] = True
            app_module.LIVE_MONITOR_FLOWS[self.user_id] = {}

        with patch.object(
            app_module,
            "stop_packet_capture",
            return_value="driver stop failed"
        ):
            response = self.client.post("/monitor/stop")

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "driver stop failed",
            response.json["monitor"]["message"]
        )
        self.assertFalse(response.json["monitor"]["running"])
        with app_module.app.app_context():
            app_module.LIVE_MONITOR_STATE.pop(self.user_id, None)

    def test_live_flow_samples_are_bounded(self):
        samples = []
        original_limit = app_module.LIVE_FLOW_MAX_PACKET_SAMPLES
        app_module.LIVE_FLOW_MAX_PACKET_SAMPLES = 3
        try:
            for value in range(5):
                app_module.append_bounded_sample(samples, value)
        finally:
            app_module.LIVE_FLOW_MAX_PACKET_SAMPLES = original_limit

        self.assertEqual(samples, [2, 3, 4])

    def test_live_inference_queue_drops_jobs_when_full(self):
        user_id = -999
        test_queue = queue.Queue(maxsize=1)
        app_module.LIVE_MONITOR_STATE.pop(user_id, None)
        app_module.LIVE_MONITOR_FLOWS[user_id] = {
            "first": {"inference_pending": True, "first_seen": 1},
            "second": {"inference_pending": True, "first_seen": 2}
        }

        try:
            with patch.object(app_module, "LIVE_INFERENCE_QUEUE", test_queue):
                first_queued = app_module.queue_live_flow_prediction({
                    "user_id": user_id,
                    "key": "first",
                    "flow": {"first_seen": 1}
                })
                second_queued = app_module.queue_live_flow_prediction({
                    "user_id": user_id,
                    "key": "second",
                    "flow": {"first_seen": 2}
                })

                state = app_module.get_live_monitor_state(user_id)
                self.assertTrue(first_queued)
                self.assertFalse(second_queued)
                self.assertEqual(state["inference_queue_pending"], 1)
                self.assertEqual(state["inference_queue_dropped"], 1)
                self.assertFalse(
                    app_module.LIVE_MONITOR_FLOWS[user_id]["second"][
                        "inference_pending"
                    ]
                )

                test_queue.get_nowait()
                test_queue.task_done()
        finally:
            app_module.LIVE_MONITOR_STATE.pop(user_id, None)
            app_module.LIVE_MONITOR_FLOWS.pop(user_id, None)

    @unittest.skipUnless(
        app_module.SCAPY_AVAILABLE,
        "Scapy is required to exercise packet flow aggregation."
    )
    def test_packet_flow_queues_scoring_outside_the_capture_callback(self):
        user_id = -998
        test_queue = queue.Queue(maxsize=1)
        app_module.LIVE_MONITOR_STATE.pop(user_id, None)
        app_module.LIVE_MONITOR_FLOWS.pop(user_id, None)
        state = app_module.get_live_monitor_state(user_id)
        state["running"] = True
        state["started_at"] = "test-monitor-session"
        packet = (
            app_module.IP(src="192.0.2.10", dst="198.51.100.20")
            / app_module.TCP(sport=12345, dport=443, flags="S")
        )

        try:
            with (
                patch.object(
                    app_module,
                    "LIVE_FLOW_PREDICT_PACKET_INTERVAL",
                    1
                ),
                patch.object(
                    app_module,
                    "LIVE_INFERENCE_QUEUE",
                    test_queue
                ),
                patch.object(
                    app_module,
                    "load_live_detection_model",
                    side_effect=AssertionError(
                        "The capture callback must not run model inference."
                    )
                )
            ):
                app_module.update_live_flow(user_id, packet)

            self.assertEqual(test_queue.qsize(), 1)
            self.assertEqual(state["inference_queue_pending"], 1)
            task = test_queue.get_nowait()
            test_queue.task_done()
            self.assertEqual(task["monitor_started_at"], "test-monitor-session")
            self.assertEqual(task["src"], "192.0.2.10")
            self.assertTrue(
                app_module.LIVE_MONITOR_FLOWS[user_id][task["key"]][
                    "inference_pending"
                ]
            )
        finally:
            app_module.LIVE_MONITOR_STATE.pop(user_id, None)
            app_module.LIVE_MONITOR_FLOWS.pop(user_id, None)

    def test_analysis_accepts_supported_structured_file(self):
        self.login()
        with patch.object(
            app_module,
            "analyze_uploaded_file",
            return_value={
                "total_records": 2,
                "threats_detected": 0,
                "benign_records": 2,
                "below_review_threshold": 2,
                "higher_score_candidates": 0,
                "review_score_threshold": 0.20,
                "higher_score_threshold": 0.65,
                "skipped_records": 0,
                "attack_breakdown": [],
                "threat_records": [],
                "average_confidence": 0,
                "records_displayed": 0,
                "records_limit": 1000
            }
        ) as analyze:
            response = self.client.post(
                "/analysis",
                data={
                    "dataset": (
                        io.BytesIO(b'{"Flow Duration": 10}'),
                        "flows.json"
                    )
                },
                content_type="multipart/form-data",
                follow_redirects=True
            )

        self.assertEqual(response.status_code, 200)
        analyze.assert_called_once()
        self.assertEqual(analyze.call_args.args[1], "flows.json")
        self.assertIn(b"File analysis completed successfully.", response.data)

    def test_analysis_persists_only_higher_score_candidate_alerts(self):
        self.login()
        response = self.post_mock_higher_score_analysis(alerts_enabled=True)

        self.assertEqual(response.status_code, 200)
        with app_module.app.app_context():
            alerts = app_module.Alert.query.filter_by(
                user_id=self.user_id
            ).all()
            self.assertEqual(len(alerts), 1)
            self.assertEqual(
                alerts[0].title,
                "Higher-score model candidate: DDoS"
            )
            self.assertEqual(alerts[0].severity, "medium")
            self.assertIn("not a confirmed incident", alerts[0].description)

    def test_analysis_does_not_persist_candidates_when_alerts_disabled(self):
        self.login()
        response = self.post_mock_higher_score_analysis(alerts_enabled=False)

        self.assertEqual(response.status_code, 200)
        with app_module.app.app_context():
            self.assertEqual(
                app_module.Alert.query.filter_by(
                    user_id=self.user_id
                ).count(),
                0
            )

    def test_analysis_rejects_raw_pcap_and_pdf_files(self):
        self.login()
        for filename in ("traffic.pcap", "report.pdf"):
            with self.subTest(filename=filename):
                response = self.client.post(
                    "/analysis",
                    data={
                        "dataset": (
                            io.BytesIO(b"not parsed"),
                            filename
                        )
                    },
                    content_type="multipart/form-data",
                    follow_redirects=True
                )
                self.assertEqual(response.status_code, 200)
                self.assertIn(b"Raw PCAP/PCAPNG and PDF files", response.data)

    def test_dashboard_shows_idle_capture_as_idle(self):
        self.login()
        with patch.object(
            app_module,
            "get_live_monitor_state",
            return_value={
                "running": False,
                "packet_count": 0,
                "flows_analyzed": 0
            }
        ):
            response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Capture is not running", response.data)
        self.assertIn(b"No analysis runs yet", response.data)
        self.assertNotIn(b"System Online", response.data)

    def test_monitor_page_shows_idle_state_and_prediction_caveat(self):
        self.login()
        monitor_state = {
            "running": False,
            "message": "Monitor is ready to start.",
            "interface": "Not selected",
            "packet_count": 0,
            "byte_count": 0,
            "threat_count": 0,
            "flows_observed": 0,
            "flows_analyzed": 0,
            "benign_predictions": 0,
            "attack_predictions": 0,
            "inference_errors": 0,
            "model_features": 0,
            "last_prediction": "Not analyzed yet",
            "packet_activity": []
        }
        with (
            patch.object(
                app_module,
                "get_live_monitor_state",
                return_value=monitor_state
            ),
            patch.object(
                app_module,
                "get_capture_interfaces",
                return_value=[{"value": "wifi0", "label": "Wi-Fi"}]
            ),
            patch.object(
                app_module,
                "get_default_capture_interface",
                return_value="wifi0"
            ),
            patch.object(
                app_module,
                "get_capture_backend_error",
                return_value=None
            )
        ):
            response = self.client.get("/monitor")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Live monitor", response.data)
        self.assertIn(b">IDLE</span>", response.data)
        self.assertIn(b"Attack classifications are investigation leads", response.data)
        self.assertIn(b"Prediction scores are uncalibrated", response.data)

    def test_analysis_alerts_and_reports_pages_render(self):
        self.login()
        for path, heading in (
            ("/analysis", b"Network analysis"),
            ("/alerts", b"Security Alerts"),
            ("/reports", b"Analysis reports")
        ):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertIn(heading, response.data)


class ConfigurationTests(unittest.TestCase):
    def test_development_secret_is_random_not_a_known_placeholder(self):
        first = app_module.resolve_secret_key("development", "")
        second = app_module.resolve_secret_key("development", "")
        self.assertNotEqual(first, second)
        self.assertNotEqual(
            first,
            "development-only-change-this-key"
        )

    def test_production_rejects_missing_or_placeholder_secret(self):
        for key in (
            "",
            "replace-with-a-random-secret",
            "short-secret"
        ):
            with self.subTest(key=key):
                with self.assertRaises(RuntimeError):
                    app_module.resolve_secret_key("production", key)

    def test_production_accepts_configured_secret(self):
        self.assertEqual(
            app_module.resolve_secret_key(
                "production",
                "a-unique-production-secret-that-is-long-enough"
            ),
            "a-unique-production-secret-that-is-long-enough"
        )


if __name__ == "__main__":
    unittest.main()
