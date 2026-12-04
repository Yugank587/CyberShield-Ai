import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pandas as pd

from ml.evaluate_external import evaluate_labeled_file


class FixtureModel:
    classes_ = np.array(["ATTACK", "BENIGN"])

    def predict_proba(self, features):
        scores = {
            1: [0.8, 0.2],
            2: [0.4, 0.6],
            3: [0.1, 0.9]
        }
        return np.array([
            scores[int(value)]
            for value in features["Flow Duration"]
        ])


class ExternalEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.root = Path(self.temporary_directory.name)
        self.dataset_path = self.root / "external.csv"
        self.model_path = self.root / "model.joblib"
        self.model_path.write_bytes(b"fixture model artifact")
        self.report_path = self.root / "model_evaluation.json"
        self.report_path.write_text(
            json.dumps({"final_model_training_files": ["training.csv"]}),
            encoding="utf-8"
        )
        self.model_patch = patch(
            "ml.evaluate_external.load_detection_bundle",
            return_value=(
                FixtureModel(),
                ["Flow Duration"],
                {"ATTACK": "DDoS", "BENIGN": "BENIGN"},
                {
                    "review_score_threshold": 0.20,
                    "higher_score_threshold": 0.65
                }
            )
        )
        self.model_patch.start()
        self.addCleanup(self.model_patch.stop)
        self.path_patch = patch(
            "ml.evaluate_external.MODEL_PATH",
            self.model_path
        )
        self.path_patch.start()
        self.addCleanup(self.path_patch.stop)
        self.report_patch = patch(
            "ml.evaluate_external.EVALUATION_PATH",
            self.report_path
        )
        self.report_patch.start()
        self.addCleanup(self.report_patch.stop)

    def evaluate(self, frame):
        frame.to_csv(self.dataset_path, index=False)
        return evaluate_labeled_file(
            self.dataset_path,
            capture_hours=1.0,
            confirm_complete_capture=True,
            benign_labels=("BENIGN", "NORMAL"),
            max_false_alerts_per_hour=1.0
        )

    def test_external_holdout_reports_alert_target_and_provenance(self):
        report = self.evaluate(pd.DataFrame({
            "Flow Duration": [1, 1, 2, 3],
            "Label": ["DDoS", "BENIGN", "Bot", "NORMAL"]
        }))

        self.assertEqual(report["evaluation_type"], "external_labeled_flow_evaluation")
        self.assertEqual(report["records_scored"], 4)
        self.assertEqual(report["higher_score_target_status"], "met")
        self.assertEqual(
            report["tiers"]["higher_score"][
                "false_positive_flows_per_hour"
            ],
            1.0
        )
        self.assertEqual(
            report["tiers"]["review"]["true_positives"],
            2
        )
        self.assertEqual(
            report["tiers"]["review"]["false_positives"],
            1
        )
        self.assertEqual(
            report["per_attack_label_recall"]["Bot"]["review_recall"],
            1.0
        )
        self.assertEqual(len(report["dataset_sha256"]), 64)
        self.assertEqual(len(report["model_sha256"]), 64)

    def test_unscorable_records_prevent_a_pass_claim(self):
        report = self.evaluate(pd.DataFrame({
            "Flow Duration": ["not numeric", 1, 3],
            "Label": ["BENIGN", "DDoS", "NORMAL"]
        }))

        self.assertEqual(report["records_unscorable"], 1)
        self.assertEqual(report["higher_score_target_status"], "not_evaluable")

    def test_false_alert_target_fails_when_hourly_limit_is_exceeded(self):
        report = self.evaluate(pd.DataFrame({
            "Flow Duration": [1, 1, 2, 3],
            "Label": ["BENIGN", "NORMAL", "DDoS", "BENIGN"]
        }))

        self.assertEqual(report["higher_score_target_status"], "not_met")
        self.assertEqual(
            report["tiers"]["higher_score"][
                "false_positive_flows_per_hour"
            ],
            2.0
        )

    def test_missing_ground_truth_label_is_rejected(self):
        self.dataset_path.write_text(
            "Flow Duration,Label\n1,\n",
            encoding="utf-8"
        )

        with self.assertRaisesRegex(ValueError, "Ground-truth label is missing"):
            evaluate_labeled_file(
                self.dataset_path,
                capture_hours=1.0,
                confirm_complete_capture=True
            )

    def test_false_alert_target_requires_complete_capture_confirmation(self):
        self.dataset_path.write_text(
            "Flow Duration,Label\n1,DDoS\n",
            encoding="utf-8"
        )

        with self.assertRaisesRegex(ValueError, "all flows"):
            evaluate_labeled_file(
                self.dataset_path,
                capture_hours=1.0,
                confirm_complete_capture=False
            )

    def test_known_training_source_is_rejected_as_non_independent(self):
        training_source = self.root / "training.csv"
        training_source.write_text(
            "Flow Duration,Label\n1,DDoS\n",
            encoding="utf-8"
        )

        with self.assertRaisesRegex(ValueError, "listed as a model training file"):
            evaluate_labeled_file(
                training_source,
                capture_hours=1.0,
                confirm_complete_capture=True
            )


if __name__ == "__main__":
    unittest.main()
