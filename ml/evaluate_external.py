import argparse
import hashlib
import json
import math
from pathlib import Path

import numpy as np
import pandas as pd

from ml.inference import (
    MODEL_PATH,
    SUPPORTED_UPLOAD_EXTENSIONS,
    find_column,
    iter_uploaded_chunks,
    load_detection_bundle
)
from ml.scoring import assess_attack_probabilities


EVALUATION_PATH = MODEL_PATH.with_name("model_evaluation.json")


def _sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _binary_metrics(true_positive, false_positive, true_negative, false_negative):
    predicted_positive = true_positive + false_positive
    actual_positive = true_positive + false_negative
    actual_negative = true_negative + false_positive
    precision = (
        true_positive / predicted_positive
        if predicted_positive else None
    )
    recall = (
        true_positive / actual_positive
        if actual_positive else None
    )
    false_positive_rate = (
        false_positive / actual_negative
        if actual_negative else None
    )
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision is not None
        and recall is not None
        and precision + recall
        else None
    )
    return {
        "true_positives": int(true_positive),
        "false_positives": int(false_positive),
        "true_negatives": int(true_negative),
        "false_negatives": int(false_negative),
        "precision": precision,
        "recall": recall,
        "false_positive_rate": false_positive_rate,
        "f1": f1
    }


def evaluate_labeled_file(
    dataset_path,
    capture_hours,
    confirm_complete_capture,
    label_column="Label",
    benign_labels=("BENIGN",),
    max_false_alerts_per_hour=1.0
):
    """Evaluate the frozen model and saved tiers on a complete labeled capture."""
    dataset_path = Path(dataset_path)
    if not dataset_path.is_file():
        raise FileNotFoundError(f"Dataset file not found: {dataset_path}")
    if dataset_path.suffix.lower() not in SUPPORTED_UPLOAD_EXTENSIONS:
        raise ValueError(
            "Unsupported dataset format. Use a labeled flow table in "
            "CSV, TSV, JSON/JSONL, Excel, Parquet, or delimited-log format."
        )
    if not confirm_complete_capture:
        raise ValueError(
            "Confirm that the dataset contains all flows from the stated "
            "capture period; sampled or filtered files cannot establish "
            "false alerts per hour."
        )
    if (
        not math.isfinite(capture_hours)
        or capture_hours <= 0
    ):
        raise ValueError("Capture duration must be a positive number of hours.")
    if (
        not math.isfinite(max_false_alerts_per_hour)
        or max_false_alerts_per_hour < 0
    ):
        raise ValueError("The false-alert target must be a finite nonnegative number.")
    if not label_column.strip():
        raise ValueError("The ground-truth label column name cannot be empty.")

    benign_values = {
        str(label).strip().casefold()
        for label in benign_labels
        if str(label).strip()
    }
    if not benign_values:
        raise ValueError("At least one benign label must be specified.")

    if not EVALUATION_PATH.is_file():
        raise ValueError(
            "The saved model evaluation report is missing, so training "
            "source files cannot be checked."
        )
    try:
        with EVALUATION_PATH.open(encoding="utf-8") as report_file:
            training_report = json.load(report_file)
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(
            "The saved model evaluation report cannot be read to verify "
            "training source files."
        ) from error

    training_files = training_report.get("final_model_training_files")
    if not isinstance(training_files, list) or not all(
        isinstance(filename, str)
        for filename in training_files
    ):
        raise ValueError(
            "The saved evaluation report does not identify its training "
            "source files; independence cannot be checked."
        )
    if dataset_path.name in training_files:
        raise ValueError(
            f"'{dataset_path.name}' is listed as a model training file, so "
            "it cannot be used as an independent evaluation set."
        )

    model, feature_columns, target_mapping, decision_policy = (
        load_detection_bundle()
    )

    counts = {
        "review": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
        "higher_score": {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    }
    attack_label_counts = {}
    attack_label_candidates = {
        "review": {},
        "higher_score": {}
    }
    records_total = 0
    records_scored = 0
    records_unscorable = 0

    with dataset_path.open("rb") as dataset_stream:
        for chunk in iter_uploaded_chunks(dataset_stream, dataset_path.name):
            if chunk.empty:
                continue
            records_total += len(chunk)
            chunk.columns = chunk.columns.astype(str).str.strip()
            normalized_columns = [
                column.casefold()
                for column in chunk.columns
            ]
            if len(normalized_columns) != len(set(normalized_columns)):
                raise ValueError(
                    "The labeled dataset contains duplicate column names."
                )

            actual_label_column = find_column(
                chunk.columns,
                [label_column]
            )
            if actual_label_column is None:
                raise ValueError(
                    f"Ground-truth label column '{label_column}' was not found."
                )

            labels = chunk[actual_label_column]
            missing_labels = labels.isna() | labels.astype(str).str.strip().eq("")
            if missing_labels.any():
                first_missing = records_total - len(chunk) + int(
                    np.flatnonzero(missing_labels.to_numpy())[0]
                ) + 1
                raise ValueError(
                    f"Ground-truth label is missing at record {first_missing}."
                )
            normalized_labels = labels.astype(str).str.strip()

            feature_frame = chunk.drop(columns=[actual_label_column]).copy()
            if "Fwd Header Length.1" in feature_frame.columns:
                feature_frame = feature_frame.drop(
                    columns=["Fwd Header Length.1"]
                )

            missing_features = [
                feature
                for feature in feature_columns
                if feature not in feature_frame.columns
            ]
            if missing_features:
                raise ValueError(
                    "The labeled dataset is missing model features: "
                    + ", ".join(missing_features[:8])
                )

            features = feature_frame.reindex(
                columns=feature_columns
            ).copy()
            for column in feature_columns:
                features[column] = pd.to_numeric(
                    features[column],
                    errors="coerce"
                )
            features = features.replace([np.inf, -np.inf], np.nan)

            valid_rows = ~features.isna().all(axis=1)
            records_unscorable += int((~valid_rows).sum())
            valid_features = features.loc[valid_rows]
            if valid_features.empty:
                continue

            truth_labels = normalized_labels.loc[valid_rows]
            actual_attack = np.array([
                label.casefold() not in benign_values
                for label in truth_labels
            ])
            assessments = assess_attack_probabilities(
                model.predict_proba(valid_features),
                model.classes_,
                target_mapping,
                decision_policy["review_score_threshold"],
                decision_policy["higher_score_threshold"]
            )
            review_prediction = np.array([
                item["tier"] != "below_threshold"
                for item in assessments
            ])
            higher_score_prediction = np.array([
                item["tier"] == "higher_score"
                for item in assessments
            ])

            for tier_name, predicted in (
                ("review", review_prediction),
                ("higher_score", higher_score_prediction)
            ):
                tier_counts = counts[tier_name]
                tier_counts["tp"] += int(
                    np.count_nonzero(actual_attack & predicted)
                )
                tier_counts["fp"] += int(
                    np.count_nonzero(~actual_attack & predicted)
                )
                tier_counts["tn"] += int(
                    np.count_nonzero(~actual_attack & ~predicted)
                )
                tier_counts["fn"] += int(
                    np.count_nonzero(actual_attack & ~predicted)
                )

            for label, is_attack, review_flag, higher_flag in zip(
                truth_labels,
                actual_attack,
                review_prediction,
                higher_score_prediction
            ):
                if not is_attack:
                    continue
                label_key = str(label)
                attack_label_counts[label_key] = (
                    attack_label_counts.get(label_key, 0) + 1
                )
                if review_flag:
                    attack_label_candidates["review"][label_key] = (
                        attack_label_candidates["review"].get(label_key, 0)
                        + 1
                    )
                if higher_flag:
                    attack_label_candidates["higher_score"][label_key] = (
                        attack_label_candidates["higher_score"].get(
                            label_key,
                            0
                        ) + 1
                    )

            records_scored += len(valid_features)

    if records_total == 0:
        raise ValueError("The labeled dataset contains no flow records.")
    if records_scored == 0:
        raise ValueError("No labeled flow records had usable model features.")

    benign_support = (
        counts["review"]["tn"]
        + counts["review"]["fp"]
    )
    tier_reports = {}
    for tier_name, values in counts.items():
        metrics = _binary_metrics(
            values["tp"],
            values["fp"],
            values["tn"],
            values["fn"]
        )
        metrics["false_positive_flows_per_hour"] = (
            values["fp"] / capture_hours
        )
        tier_reports[tier_name] = metrics

    high_score_false_alerts = tier_reports[
        "higher_score"
    ]["false_positive_flows_per_hour"]
    target_status = (
        "not_evaluable"
        if records_unscorable or benign_support == 0
        else (
            "met"
            if high_score_false_alerts <= max_false_alerts_per_hour
            else "not_met"
        )
    )

    per_attack_label = {}
    for label, support in sorted(attack_label_counts.items()):
        per_attack_label[label] = {
            "support": support,
            "review_recall": (
                attack_label_candidates["review"].get(label, 0) / support
            ),
            "higher_score_recall": (
                attack_label_candidates["higher_score"].get(label, 0)
                / support
            )
        }

    return {
        "evaluation_type": "external_labeled_flow_evaluation",
        "dataset_name": dataset_path.name,
        "dataset_sha256": _sha256_file(dataset_path),
        "model_sha256": _sha256_file(MODEL_PATH),
        "capture_hours": capture_hours,
        "complete_capture_confirmed": True,
        "label_column": label_column,
        "benign_labels": sorted(benign_values),
        "records_total": records_total,
        "records_scored": records_scored,
        "records_unscorable": records_unscorable,
        "decision_policy": decision_policy,
        "max_false_alerts_per_hour": max_false_alerts_per_hour,
        "higher_score_target_status": target_status,
        "tiers": tier_reports,
        "per_attack_label_recall": per_attack_label
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate the frozen CyberShield model on an independent, "
            "labeled flow capture. This command does not train or tune."
        )
    )
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--capture-hours", required=True, type=float)
    parser.add_argument(
        "--confirm-complete-capture",
        required=True,
        action="store_true",
        help="Confirm the file contains all flows from the stated duration."
    )
    parser.add_argument("--label-column", default="Label")
    parser.add_argument(
        "--benign-label",
        action="append",
        dest="benign_labels",
        help="Benign label value; repeat for aliases. Defaults to BENIGN."
    )
    parser.add_argument(
        "--max-false-alerts-per-hour",
        type=float,
        default=1.0
    )
    parser.add_argument(
        "--report",
        type=Path,
        help="Optional new JSON report path; an existing file is never overwritten."
    )
    args = parser.parse_args(argv)

    try:
        report = evaluate_labeled_file(
            args.dataset,
            capture_hours=args.capture_hours,
            confirm_complete_capture=args.confirm_complete_capture,
            label_column=args.label_column,
            benign_labels=args.benign_labels or ("BENIGN",),
            max_false_alerts_per_hour=args.max_false_alerts_per_hour
        )
    except (FileNotFoundError, OSError, ValueError, pd.errors.ParserError) as error:
        parser.error(str(error))

    rendered_report = json.dumps(
        report,
        indent=2,
        allow_nan=False
    )
    if args.report:
        try:
            with args.report.open("x", encoding="utf-8") as report_file:
                report_file.write(rendered_report)
                report_file.write("\n")
        except OSError as error:
            parser.error(f"Could not write evaluation report: {error}")
    print(rendered_report)


if __name__ == "__main__":
    main()
