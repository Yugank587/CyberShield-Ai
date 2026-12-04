import io
import json
import unittest
from unittest.mock import patch

import numpy as np
import pandas as pd

from ml.inference import analyze_uploaded_csv, analyze_uploaded_file


class StubModel:
    classes_ = np.array(["ATTACK", "BENIGN"])

    def predict(self, features):
        return np.array(["ATTACK", "BENIGN"])[:len(features)]

    def predict_proba(self, features):
        return np.array([[0.8, 0.2], [0.1, 0.9]])[:len(features)]


DEFAULT_DECISION_POLICY = {
    "review_score_threshold": 0.20,
    "higher_score_threshold": 0.65
}


class CsvInferenceTests(unittest.TestCase):
    def test_analysis_returns_bounded_results_and_source_details(self):
        csv_data = (
            "Flow Duration,Source IP,Destination IP,Label\n"
            "10,192.0.2.1,198.51.100.1,ATTACK\n"
            "20,192.0.2.2,198.51.100.2,BENIGN\n"
        )
        with patch(
            "ml.inference.load_detection_bundle",
            return_value=(
                StubModel(),
                ["Flow Duration"],
                {"ATTACK": "DDoS", "BENIGN": "BENIGN"},
                DEFAULT_DECISION_POLICY
            )
        ):
            result = analyze_uploaded_csv(
                io.BytesIO(csv_data.encode("utf-8"))
            )

        self.assertEqual(result["total_records"], 2)
        self.assertEqual(result["threats_detected"], 1)
        self.assertEqual(result["benign_records"], 1)
        self.assertEqual(result["higher_score_candidates"], 1)
        self.assertEqual(
            result["attack_breakdown"][0]["higher_score_count"],
            1
        )
        self.assertEqual(result["attack_breakdown"][0]["attack_type"], "DDoS")
        self.assertEqual(
            result["threat_records"][0]["details"]["source_ip"],
            "192.0.2.1"
        )

    def test_missing_model_features_are_rejected(self):
        with patch(
            "ml.inference.load_detection_bundle",
            return_value=(
                StubModel(),
                ["Flow Duration", "Protocol"],
                {},
                DEFAULT_DECISION_POLICY
            )
        ):
            with self.assertRaisesRegex(ValueError, "missing required"):
                analyze_uploaded_csv(
                    io.BytesIO(b"Flow Duration,Label\n10,ATTACK\n")
                )

    def test_rows_with_no_numeric_features_are_rejected(self):
        with patch(
            "ml.inference.load_detection_bundle",
            return_value=(
                StubModel(),
                ["Flow Duration"],
                {},
                DEFAULT_DECISION_POLICY
            )
        ):
            with self.assertRaisesRegex(ValueError, "no usable"):
                analyze_uploaded_csv(
                    io.BytesIO(
                        b"Flow Duration\nnot-a-number\n"
                    )
                )


class StructuredFileInferenceTests(unittest.TestCase):
    def setUp(self):
        self.model_patch = patch(
            "ml.inference.load_detection_bundle",
            return_value=(
                StubModel(),
                ["Flow Duration"],
                {"ATTACK": "DDoS", "BENIGN": "BENIGN"},
                DEFAULT_DECISION_POLICY
            )
        )
        self.model_patch.start()
        self.addCleanup(self.model_patch.stop)

    def assert_two_records_analyzed(self, result):
        self.assertEqual(result["total_records"], 2)
        self.assertEqual(result["threats_detected"], 1)
        self.assertEqual(result["benign_records"], 1)

    def test_json_records_are_analyzed(self):
        data = json.dumps([
            {"Flow Duration": 10, "Label": "ATTACK"},
            {"Flow Duration": 20, "Label": "BENIGN"}
        ])
        result = analyze_uploaded_file(
            io.BytesIO(data.encode("utf-8")),
            "flows.json"
        )
        self.assert_two_records_analyzed(result)

    def test_json_lines_are_analyzed(self):
        data = (
            '{"Flow Duration":10}\n'
            '{"Flow Duration":20}\n'
        )
        result = analyze_uploaded_file(
            io.BytesIO(data.encode("utf-8")),
            "flows.jsonl"
        )
        self.assert_two_records_analyzed(result)

    def test_json_extension_accepts_line_delimited_records(self):
        data = (
            '{"Flow Duration":10}\n'
            '{"Flow Duration":20}\n'
        )
        result = analyze_uploaded_file(
            io.BytesIO(data.encode("utf-8")),
            "flows.json"
        )
        self.assert_two_records_analyzed(result)

    def test_invalid_json_has_actionable_error(self):
        with self.assertRaisesRegex(ValueError, "JSON file is invalid"):
            analyze_uploaded_file(
                io.BytesIO(b"not-json"),
                "flows.json"
            )

    def test_tabular_log_with_flow_features_is_analyzed(self):
        data = (
            "Flow Duration\tLabel\n"
            "10\tATTACK\n"
            "20\tBENIGN\n"
        )
        result = analyze_uploaded_file(
            io.BytesIO(data.encode("utf-8")),
            "flows.log"
        )
        self.assert_two_records_analyzed(result)

    def test_excel_rows_are_analyzed(self):
        from openpyxl import Workbook

        workbook = Workbook()
        sheet = workbook.active
        sheet.append(["Flow Duration", "Label"])
        sheet.append([10, "ATTACK"])
        sheet.append([20, "BENIGN"])
        file_stream = io.BytesIO()
        workbook.save(file_stream)
        file_stream.seek(0)

        result = analyze_uploaded_file(file_stream, "flows.xlsx")
        self.assert_two_records_analyzed(result)

    def test_parquet_rows_are_analyzed(self):
        file_stream = io.BytesIO()
        pd.DataFrame({
            "Flow Duration": [10, 20],
            "Label": ["ATTACK", "BENIGN"]
        }).to_parquet(file_stream, index=False)
        file_stream.seek(0)

        result = analyze_uploaded_file(file_stream, "flows.parquet")
        self.assert_two_records_analyzed(result)

    def test_raw_packet_capture_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Raw PCAP/PCAPNG"):
            analyze_uploaded_file(io.BytesIO(b"capture"), "traffic.pcap")

    def test_analysis_record_limit_is_enforced(self):
        data = b'{"Flow Duration":10}\n{"Flow Duration":20}\n'
        with patch("ml.inference.MAX_ANALYSIS_RECORDS", 1):
            with self.assertRaisesRegex(ValueError, "analysis limit"):
                analyze_uploaded_file(
                    io.BytesIO(data),
                    "flows.jsonl"
                )

    def test_analysis_uses_the_thresholds_saved_with_the_model(self):
        policy = {
            "review_score_threshold": 0.20,
            "higher_score_threshold": 0.90
        }
        data = b"Flow Duration\n10\n20\n"

        with patch(
            "ml.inference.load_detection_bundle",
            return_value=(
                StubModel(),
                ["Flow Duration"],
                {"ATTACK": "DDoS", "BENIGN": "BENIGN"},
                policy
            )
        ):
            result = analyze_uploaded_csv(io.BytesIO(data))

        self.assertEqual(result["threats_detected"], 1)
        self.assertEqual(result["higher_score_candidates"], 0)
        self.assertEqual(result["review_score_threshold"], 0.20)
        self.assertEqual(result["higher_score_threshold"], 0.90)


if __name__ == "__main__":
    unittest.main()
