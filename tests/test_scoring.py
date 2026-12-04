import unittest

import numpy as np

from ml.scoring import assess_attack_probabilities


class AttackScoringTests(unittest.TestCase):
    def test_sums_attack_classes_into_two_manual_review_tiers(self):
        assessments = assess_attack_probabilities(
            np.array([
                [0.55, 0.30, 0.15],
                [0.30, 0.35, 0.35],
                [0.85, 0.10, 0.05]
            ]),
            ["BENIGN", "DDoS", "PortScan"]
        )

        self.assertEqual(
            [item["tier"] for item in assessments],
            ["review", "higher_score", "below_threshold"]
        )
        self.assertEqual(assessments[0]["attack_type"], "DDoS")
        self.assertAlmostEqual(assessments[0]["attack_score"], 0.45)

    def test_mapped_benign_class_is_excluded_from_attack_score(self):
        assessments = assess_attack_probabilities(
            [0.7, 0.3],
            ["NORMAL", "INTRUSION"],
            {"NORMAL": "BENIGN", "INTRUSION": "DDoS"}
        )

        self.assertEqual(assessments[0]["tier"], "review")
        self.assertEqual(assessments[0]["attack_type"], "DDoS")
        self.assertAlmostEqual(assessments[0]["attack_score"], 0.3)

    def test_rejects_malformed_probability_rows(self):
        with self.assertRaisesRegex(ValueError, "sum to 1"):
            assess_attack_probabilities([0.4, 0.4], ["BENIGN", "ATTACK"])


if __name__ == "__main__":
    unittest.main()
