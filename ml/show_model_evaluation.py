import json
from pathlib import Path


REPORT_PATH = (
    Path(__file__).resolve().parent.parent
    / "models"
    / "model_evaluation.json"
)


def main():
    if not REPORT_PATH.is_file():
        raise SystemExit(
            "No held-out evaluation report is available. "
            "Run `python -m ml.train_model` with the CIC-IDS2017 files first."
        )

    with REPORT_PATH.open(encoding="utf-8") as report_file:
        report = json.load(report_file)

    metrics = report["metrics"]
    print("CIC-IDS2017 class-covered holdout evaluation")
    print("Cross-source challenge file:", report["holdout_file"])
    print("Stratified training records:", report["training_records"])
    print("Stratified holdout records:", report["holdout_records"])
    print("Final model training records:", report["final_model_training_records"])
    print("Final model classes:", report["model_classes"])
    print("Unseen holdout labels:", report["unseen_holdout_labels"])
    print("Sampling note:", report["sampling_note"])
    print("Detection limitation:", report["detection_limitation_note"])
    print("Validation caveat:", report["validation_caveat"])

    decision_policy = report.get("decision_policy")
    if decision_policy:
        print(
            "Provisional raw-score thresholds:",
            f"review={decision_policy['review_score_threshold']:.2f},",
            f"higher-score={decision_policy['higher_score_threshold']:.2f}"
        )
    else:
        print("No saved two-tier screening policy is present in this report.")

    def print_candidate_metrics(label, candidate_metrics):
        attack_class = candidate_metrics["per_class"]["ATTACK"]
        print(
            f"{label}:",
            f"precision={attack_class['precision']:.4f},",
            f"recall={attack_class['recall']:.4f},",
            f"F1={attack_class['f1']:.4f},",
            f"support={attack_class['support']}"
        )

    attack_metrics = report["attack_detection_metrics"]
    attack_class = attack_metrics["per_class"]["ATTACK"]
    print(
        "Attack detection on stratified holdout:",
        f"precision={attack_class['precision']:.4f},",
        f"recall={attack_class['recall']:.4f},",
        f"F1={attack_class['f1']:.4f},",
        f"support={attack_class['support']}"
    )
    if decision_policy:
        print_candidate_metrics(
            "Review-tier candidates on stratified holdout",
            report["review_candidate_metrics"]
        )
        print_candidate_metrics(
            "Higher-score candidates on stratified holdout",
            report["higher_score_candidate_metrics"]
        )
    print()
    print("Accuracy:", f"{metrics['accuracy']:.4f}")
    print("Balanced accuracy:", f"{metrics['balanced_accuracy']:.4f}")
    print("Macro F1:", f"{metrics['macro_f1']:.4f}")
    print("Weighted F1:", f"{metrics['weighted_f1']:.4f}")
    source_holdout = report["source_file_holdout"]
    source_attack = source_holdout["attack_detection_metrics"]["per_class"]["ATTACK"]
    print()
    print("Whole-source holdout:", source_holdout["holdout_file"])
    print(
        "Attack detection on whole-source holdout:",
        f"precision={source_attack['precision']:.4f},",
        f"recall={source_attack['recall']:.4f},",
        f"F1={source_attack['f1']:.4f},",
        f"support={source_attack['support']}"
    )
    if decision_policy:
        print_candidate_metrics(
            "Review-tier candidates on whole-source holdout",
            source_holdout["review_candidate_metrics"]
        )
        print_candidate_metrics(
            "Higher-score candidates on whole-source holdout",
            source_holdout["higher_score_candidate_metrics"]
        )
    print()
    print("Per-class metrics:")
    for label, values in metrics["per_class"].items():
        print(
            f"{label}: precision={values['precision']:.4f}, "
            f"recall={values['recall']:.4f}, "
            f"F1={values['f1']:.4f}, "
            f"support={values['support']}"
        )


if __name__ == "__main__":
    main()
