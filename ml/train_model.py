import json
import os
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn

from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline

from ml.evaluation import evaluate_predictions
from ml.scoring import (
    HIGHER_SCORE_THRESHOLD,
    REVIEW_SCORE_THRESHOLD,
    assess_attack_probabilities
)

# --------------------------------------------------
# PROJECT CONFIGURATION
# --------------------------------------------------

PROJECT_DIR = Path(__file__).resolve().parent.parent
DATASET_DIR = PROJECT_DIR / "datasets"
MODEL_DIR = PROJECT_DIR / "models"

MODEL_PATH = MODEL_DIR / "cybershield_model.joblib"
TEMP_MODEL_PATH = MODEL_DIR / "cybershield_model.joblib.tmp"
EVALUATION_PATH = MODEL_DIR / "model_evaluation.json"
HOLDOUT_FILE = os.getenv(
    "CYBERSHIELD_HOLDOUT_FILE",
    "Tuesday-WorkingHours.pcap_ISCX.csv"
)

CHUNK_SIZE = 100_000

BENIGN_LIMIT = 150_000
ATTACK_LIMIT_PER_CATEGORY = 10_000

RANDOM_STATE = 42


# --------------------------------------------------
# LABEL NORMALIZATION
# --------------------------------------------------

def normalize_label(value):

    label = str(value).strip()

    # Replace corrupted separator characters.
    label = label.replace("\ufffd", "-")
    label = label.replace("\uFFFD", "-")

    # Normalize dash characters.
    label = label.replace("–", "-")
    label = label.replace("—", "-")

    # Normalize spacing.
    label = " ".join(label.split())

    # Standardize known CIC-IDS2017 labels.
    known_labels = {
        "Web Attack - Brute Force":
            "Web Attack - Brute Force",

        "Web Attack - XSS":
            "Web Attack - XSS",

        "Web Attack - Sql Injection":
            "Web Attack - SQL Injection",

        "Web Attack - SQL Injection":
            "Web Attack - SQL Injection",

        "BENIGN": "BENIGN"
    }

    return known_labels.get(label, label)


# --------------------------------------------------
# DATA COLLECTION AND SAMPLING
# --------------------------------------------------

def collect_training_data(holdout_file=HOLDOUT_FILE):

    csv_files = sorted(DATASET_DIR.glob("*.csv"))

    if not csv_files:
        raise FileNotFoundError(
            "No CSV files found in the datasets folder."
        )

    training_samples = {}
    holdout_samples = {}
    total_rows = 0

    print("\nReading CIC-IDS2017 dataset...")
    print("Dataset folder:", DATASET_DIR)

    if not any(path.name == holdout_file for path in csv_files):
        raise FileNotFoundError(
            f"Holdout CSV '{holdout_file}' was not found. "
            "Set CYBERSHIELD_HOLDOUT_FILE to an available dataset file."
        )

    for file_path in csv_files:
        samples = (
            holdout_samples
            if file_path.name == holdout_file
            else training_samples
        )

        print("\nProcessing:", file_path.name)

        for chunk in pd.read_csv(
            file_path,
            chunksize=CHUNK_SIZE,
            low_memory=False,
            encoding="utf-8",
            encoding_errors="replace"
        ):

            chunk.columns = (
                chunk.columns.astype(str).str.strip()
            )

            label_column = next(
                (
                    column for column in chunk.columns
                    if column.lower() == "label"
                ),
                None
            )

            if label_column is None:
                raise ValueError(
                    f"Label column missing in {file_path.name}"
                )

            chunk[label_column] = (
                chunk[label_column]
                .astype("string")
                .str.strip()
                .map(normalize_label)
            )

            chunk = chunk.dropna(
                subset=[label_column]
            )

            total_rows += len(chunk)

            # Remove duplicated CIC-IDS2017 feature.
            if "Fwd Header Length.1" in chunk.columns:
                chunk = chunk.drop(
                    columns=["Fwd Header Length.1"]
                )

            feature_columns = [
                column for column in chunk.columns
                if column != label_column
            ]

            # Convert model features into numeric values.
            for column in feature_columns:

                chunk[column] = pd.to_numeric(
                    chunk[column],
                    errors="coerce"
                )

            chunk[feature_columns] = (
                chunk[feature_columns].replace(
                    [np.inf, -np.inf],
                    np.nan
                )
            )

            # Remove rows with no usable feature values.
            chunk = chunk.dropna(
                subset=feature_columns,
                how="all"
            )

            # Sample each original attack category separately.
            for original_label, group in chunk.groupby(
                label_column,
                sort=False
            ):

                label = normalize_label(original_label)

                if label.upper() == "BENIGN":
                    limit = BENIGN_LIMIT
                    label = "BENIGN"
                else:
                    limit = ATTACK_LIMIT_PER_CATEGORY

                group = group.drop(
                    columns=[label_column]
                ).copy()

                group["Target"] = label

                if label not in samples:

                    samples[label] = group

                else:

                    samples[label] = pd.concat(
                        [samples[label], group],
                        ignore_index=True
                    )

                # Keep the configured maximum for each category.
                if len(samples[label]) > limit:

                    samples[label] = samples[label].sample(
                        n=limit,
                        random_state=RANDOM_STATE
                    ).reset_index(drop=True)

        print("Completed:", file_path.name)

    if not training_samples or not holdout_samples:
        raise ValueError(
            "Training and holdout files must both contain usable records."
        )

    def finalize_samples(samples, description):
        data = pd.concat(list(samples.values()), ignore_index=True)
        data = data.drop_duplicates().sample(
            frac=1,
            random_state=RANDOM_STATE
        ).reset_index(drop=True)

        if description == "training":
            class_counts = data["Target"].value_counts()
            rare_classes = class_counts[class_counts < 2].index.tolist()

            if rare_classes:
                print("\nClasses excluded due to insufficient training samples:")
                for label in rare_classes:
                    print("-", label)
                data = data[~data["Target"].isin(rare_classes)].copy()

        return data

    training_data = finalize_samples(training_samples, "training")
    holdout_data = finalize_samples(holdout_samples, "holdout")

    if training_data.empty or holdout_data.empty:
        raise ValueError(
            "The selected files did not produce usable training and holdout records."
        )

    print("\n" + "=" * 65)
    print("LEAKAGE-RESISTANT DATASET SUMMARY")
    print("=" * 65)

    print("Total rows scanned:", f"{total_rows:,}")
    print("Training records:", f"{len(training_data):,}")
    print("Held-out records:", f"{len(holdout_data):,}")
    print("Held-out file:", holdout_file)

    print("\nTraining records per attack category:")

    print(
        training_data["Target"]
        .value_counts()
        .to_string()
    )

    print("\nHeld-out records per attack category:")
    print(holdout_data["Target"].value_counts().to_string())

    return training_data, holdout_data


# --------------------------------------------------
# MODEL TRAINING
# --------------------------------------------------

def build_model(min_samples_leaf=1):
    return Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        (
            "classifier",
            RandomForestClassifier(
                n_estimators=150,
                max_depth=25,
                min_samples_split=4,
                min_samples_leaf=min_samples_leaf,
                class_weight="balanced",
                random_state=RANDOM_STATE,
                n_jobs=-1
            )
        )
    ])


def build_extra_trees_model():
    return Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        (
            "classifier",
            ExtraTreesClassifier(
                n_estimators=150,
                max_depth=25,
                min_samples_split=4,
                min_samples_leaf=2,
                class_weight="balanced",
                random_state=RANDOM_STATE,
                n_jobs=-1
            )
        )
    ])


def remove_conflicting_feature_groups(data, feature_columns):
    """Drop exact duplicate feature groups with contradictory labels."""
    data = data.reindex(columns=feature_columns + ["Target"]).copy()
    data["_feature_group"] = pd.util.hash_pandas_object(
        data[feature_columns],
        index=False
    ).to_numpy()
    label_counts = data.groupby("_feature_group")["Target"].nunique()
    ambiguous_groups = set(label_counts[label_counts > 1].index)
    data = data.loc[
        ~data["_feature_group"].isin(ambiguous_groups)
    ].drop_duplicates("_feature_group")
    return (
        data.drop(columns=["_feature_group"]).reset_index(drop=True),
        len(ambiguous_groups)
    )


def make_stratified_folds(data, feature_columns, n_splits=5):
    """Create duplicate-aware folds with coverage for every target class."""
    data, ambiguous_group_count = remove_conflicting_feature_groups(
        data,
        feature_columns
    )
    groups = pd.util.hash_pandas_object(
        data[feature_columns],
        index=False
    ).to_numpy()

    class_counts = data["Target"].value_counts()
    underrepresented = class_counts[class_counts < n_splits]
    if not underrepresented.empty:
        raise ValueError(
            "Stratified evaluation requires at least "
            f"{n_splits} unique feature rows per class; insufficient "
            "classes: "
            + ", ".join(
                f"{label} ({count})"
                for label, count in underrepresented.items()
            )
        )

    X = data[feature_columns]
    y = data["Target"].astype(str)
    splitter = StratifiedGroupKFold(
        n_splits=n_splits,
        shuffle=True,
        random_state=RANDOM_STATE
    )
    splits = list(splitter.split(X, y, groups))
    return X, y, splits, {
        "folds": n_splits,
        "ambiguous_feature_groups_removed": ambiguous_group_count,
        "unique_records": int(len(data))
    }


def make_stratified_holdout(data, feature_columns, fold=1, n_splits=5):
    """Return one deterministic duplicate-aware stratified fold."""
    X, y, splits, split_info = make_stratified_folds(
        data,
        feature_columns,
        n_splits
    )
    if not 0 <= fold < len(splits):
        raise ValueError(
            f"Evaluation fold must be between 0 and {len(splits) - 1}."
        )

    training_indices, holdout_indices = splits[fold]
    return (
        X.iloc[training_indices],
        y.iloc[training_indices],
        X.iloc[holdout_indices],
        y.iloc[holdout_indices],
        {
            **split_info,
            "fold": fold
        }
    )


def binary_attack_metrics(y_true, y_pred):
    """Measure attack-vs-benign detection, independent of attack subtype."""
    true_binary = [
        "BENIGN" if str(label).upper() == "BENIGN" else "ATTACK"
        for label in y_true
    ]
    predicted_binary = [
        "BENIGN" if str(label).upper() == "BENIGN" else "ATTACK"
        for label in y_pred
    ]
    return evaluate_predictions(
        true_binary,
        predicted_binary,
        ["BENIGN", "ATTACK"]
    )


def attack_score_metrics(y_true, assessments, threshold):
    """Evaluate a raw-score screening threshold as attack vs benign."""
    true_binary = [
        "BENIGN" if str(label).upper() == "BENIGN" else "ATTACK"
        for label in y_true
    ]
    predicted_binary = [
        "ATTACK" if item["attack_score"] >= threshold else "BENIGN"
        for item in assessments
    ]
    return evaluate_predictions(
        true_binary,
        predicted_binary,
        ["BENIGN", "ATTACK"]
    )


def train_model(holdout_file=HOLDOUT_FILE):
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    training_data, holdout_data = collect_training_data(holdout_file)
    feature_columns = [
        column for column in training_data.columns
        if column != "Target"
    ]
    feature_columns = (
        training_data[feature_columns]
        .dropna(axis=1, how="all")
        .columns.tolist()
    )
    training_data, ambiguous_training_groups_removed = (
        remove_conflicting_feature_groups(
            training_data,
            feature_columns
        )
    )
    holdout_data, ambiguous_holdout_groups_removed = (
        remove_conflicting_feature_groups(
            holdout_data,
            feature_columns
        )
    )
    X_train = training_data.drop(columns=["Target"])
    y_train = training_data["Target"].astype(str)
    feature_columns = X_train.columns.tolist()

    if y_train.nunique() < 2 or (y_train.value_counts() < 2).any():
        raise ValueError(
            "Training requires at least two classes with two records each."
        )

    X_holdout = holdout_data.reindex(columns=feature_columns).copy()
    y_holdout = holdout_data["Target"].astype(str)

    training_hashes = pd.util.hash_pandas_object(
        X_train,
        index=False
    ).to_numpy()
    holdout_hashes = pd.util.hash_pandas_object(
        X_holdout,
        index=False
    ).to_numpy()
    duplicate_holdout_rows = np.isin(
        holdout_hashes,
        training_hashes
    )
    removed_duplicates = int(duplicate_holdout_rows.sum())
    X_holdout = X_holdout.loc[~duplicate_holdout_rows]
    y_holdout = y_holdout.loc[~duplicate_holdout_rows]

    if X_holdout.empty:
        raise ValueError(
            "All holdout records duplicate training features; "
            "choose a different CYBERSHIELD_HOLDOUT_FILE."
        )

    print("\nNumber of model features:", len(feature_columns))
    print("Training classes:", y_train.nunique())
    print("Training records:", f"{len(X_train):,}")
    print("Held-out records:", f"{len(X_holdout):,}")
    print("Duplicate holdout records removed:", f"{removed_duplicates:,}")

    unseen_holdout_labels = sorted(
        set(y_holdout.unique()) - set(y_train.unique())
    )

    production_data = pd.concat(
        [training_data, holdout_data],
        ignore_index=True
    ).drop_duplicates().reset_index(drop=True)
    production_data, ambiguous_production_groups_removed = (
        remove_conflicting_feature_groups(
            production_data,
            feature_columns
        )
    )
    X_production = production_data.reindex(columns=feature_columns).copy()
    y_production = production_data["Target"].astype(str)

    X_grouped, y_grouped, grouped_folds, stratified_split = (
        make_stratified_folds(
            training_data,
            feature_columns
        )
    )

    validation_indices = grouped_folds[0][1]
    source_test_indices = grouped_folds[1][1]
    selection_train_indices = np.concatenate([
        grouped_folds[index][1]
        for index in (2, 3, 4)
    ])
    stratified_train_indices = np.concatenate([
        grouped_folds[index][1]
        for index in (0, 2, 3, 4)
    ])
    candidate_models = {
        "random_forest_min_samples_leaf_2": build_model(
            min_samples_leaf=2
        ),
        "extra_trees_min_samples_leaf_2": build_extra_trees_model(),
        "random_forest_min_samples_leaf_1": build_model(
            min_samples_leaf=1
        )
    }
    candidate_macro_f1 = {}

    print("\nSelecting model on the validation fold...")
    for candidate_name, candidate_model in candidate_models.items():
        candidate_model.fit(
            X_grouped.iloc[selection_train_indices],
            y_grouped.iloc[selection_train_indices]
        )
        candidate_predictions = candidate_model.predict(
            X_grouped.iloc[validation_indices]
        )
        candidate_metrics = evaluate_predictions(
            y_grouped.iloc[validation_indices].tolist(),
            candidate_predictions.tolist(),
            set(y_grouped.unique())
        )
        candidate_macro_f1[candidate_name] = candidate_metrics["macro_f1"]
        print(
            candidate_name,
            "validation macro F1:",
            f"{candidate_metrics['macro_f1']:.4f}"
        )

    selected_candidate = max(
        candidate_macro_f1,
        key=candidate_macro_f1.get
    )
    if selected_candidate == "extra_trees_min_samples_leaf_2":
        build_selected_model = build_extra_trees_model
        selected_model_settings = {
            "name": "ExtraTreesClassifier",
            "n_estimators": 150,
            "max_depth": 25,
            "min_samples_split": 4,
            "min_samples_leaf": 2,
            "class_weight": "balanced"
        }
    elif selected_candidate == "random_forest_min_samples_leaf_2":
        build_selected_model = lambda: build_model(min_samples_leaf=2)
        selected_model_settings = {
            "name": "RandomForestClassifier",
            "n_estimators": 150,
            "max_depth": 25,
            "min_samples_split": 4,
            "min_samples_leaf": 2,
            "class_weight": "balanced"
        }
    else:
        build_selected_model = lambda: build_model(min_samples_leaf=1)
        selected_model_settings = {
            "name": "RandomForestClassifier",
            "n_estimators": 150,
            "max_depth": 25,
            "min_samples_split": 4,
            "min_samples_leaf": 1,
            "class_weight": "balanced"
        }

    print("\nFitting selected model on the class-covered training folds...")
    stratified_model = build_selected_model()
    stratified_model.fit(
        X_grouped.iloc[stratified_train_indices],
        y_grouped.iloc[stratified_train_indices]
    )
    X_stratified_train = X_grouped.iloc[stratified_train_indices]
    y_stratified_train = y_grouped.iloc[stratified_train_indices]
    X_stratified_holdout = X_grouped.iloc[source_test_indices]
    y_stratified_holdout = y_grouped.iloc[source_test_indices]
    stratified_predictions = stratified_model.predict(
        X_stratified_holdout
    )
    stratified_metrics = evaluate_predictions(
        y_stratified_holdout.tolist(),
        stratified_predictions.tolist(),
        set(y_stratified_train.unique())
        | set(y_stratified_holdout.unique())
    )
    stratified_attack_metrics = binary_attack_metrics(
        y_stratified_holdout.tolist(),
        stratified_predictions.tolist()
    )
    stratified_assessments = assess_attack_probabilities(
        stratified_model.predict_proba(X_stratified_holdout),
        stratified_model.classes_
    )
    stratified_review_metrics = attack_score_metrics(
        y_stratified_holdout.tolist(),
        stratified_assessments,
        REVIEW_SCORE_THRESHOLD
    )
    stratified_higher_score_metrics = attack_score_metrics(
        y_stratified_holdout.tolist(),
        stratified_assessments,
        HIGHER_SCORE_THRESHOLD
    )

    print("\nFitting independent-source challenge model...")
    source_model = build_selected_model()
    source_model.fit(X_train, y_train)
    source_predictions = source_model.predict(X_holdout)
    source_assessments = assess_attack_probabilities(
        source_model.predict_proba(X_holdout),
        source_model.classes_
    )
    source_metrics = evaluate_predictions(
        y_holdout.tolist(),
        source_predictions.tolist(),
        set(source_model.classes_) | set(y_holdout.unique())
    )
    source_attack_metrics = binary_attack_metrics(
        y_holdout.tolist(),
        source_predictions.tolist()
    )
    source_review_metrics = attack_score_metrics(
        y_holdout.tolist(),
        source_assessments,
        REVIEW_SCORE_THRESHOLD
    )
    source_higher_score_metrics = attack_score_metrics(
        y_holdout.tolist(),
        source_assessments,
        HIGHER_SCORE_THRESHOLD
    )

    print("\nFitting final model on all available labeled source files...")
    model = build_selected_model()
    model.fit(X_production, y_production)

    detection_limitation_note = (
        "These labels were absent from the evaluation model's training "
        "split and could not be predicted in this holdout: "
        + ", ".join(unseen_holdout_labels)
        + ". The final model is retrained on all source files, including "
        "these labels, but this evaluation does not validate its "
        "generalization to them."
        if unseen_holdout_labels
        else (
            "All holdout labels were represented in the evaluation "
            "training split. The final model is retrained on all source "
            "files; this same-corpus result is not external validation."
        )
    )

    training_files = sorted(
        path.name
        for path in DATASET_DIR.glob("*.csv")
        if path.name != holdout_file
    )
    model_report = {
        "model_type": "multiclass",
        "python_version": sys.version.split()[0],
        "sklearn_version": sklearn.__version__,
        "evaluation_method": (
            "Primary metrics use a stratified, duplicate-aware fold from "
            "the training source files; the configured complete-source "
            "holdout file is excluded. Rows from other captures may occur "
            "on both sides, so this is within-capture validation, not "
            "independent-network validation. The whole-file challenge is "
            "reported separately and has been inspected during development."
        ),
        "holdout_file": holdout_file,
        "training_files": training_files,
        "training_records": int(len(X_stratified_train)),
        "holdout_records": int(len(X_stratified_holdout)),
        "stratified_split": {
            **stratified_split,
            "excluded_source_file": holdout_file,
            "validation_fold": 0,
            "test_fold": 1,
            "validation_records": int(len(validation_indices)),
            "test_records": int(len(source_test_indices))
        },
        "ambiguous_feature_groups_removed": {
            "training": ambiguous_training_groups_removed,
            "source_file_holdout": ambiguous_holdout_groups_removed,
            "final_training_data": ambiguous_production_groups_removed
        },
        "model_selection": {
            "selected_candidate": selected_candidate,
            "validation_fold": 0,
            "candidate_macro_f1": candidate_macro_f1,
            "selection_note": (
                "The candidate with the highest macro F1 on validation fold "
                "0 is refit on the remaining training folds plus fold 0; "
                "test fold 1 is not used for model selection."
            )
        },
        "source_file_holdout": {
            "holdout_file": holdout_file,
            "status": "development_challenge_not_blind",
            "training_records": int(len(X_train)),
            "holdout_records": int(len(X_holdout)),
            "duplicate_holdout_records_removed": removed_duplicates,
            "unseen_labels": unseen_holdout_labels,
            "metrics": source_metrics,
            "attack_detection_metrics": source_attack_metrics,
            "review_candidate_metrics": source_review_metrics,
            "higher_score_candidate_metrics": source_higher_score_metrics
        },
        "final_model_training_files": sorted(
            path.name for path in DATASET_DIR.glob("*.csv")
        ),
        "final_model_training_records": int(len(X_production)),
        "model_classes": [str(label) for label in model.classes_],
        "duplicate_holdout_records_removed": removed_duplicates,
        "random_state": RANDOM_STATE,
        "pipeline": {
            "imputer": "median",
            "classifier": selected_model_settings
        },
        "sampling_limits": {
            "benign_training_records": BENIGN_LIMIT,
            "attack_training_records_per_class": ATTACK_LIMIT_PER_CATEGORY
        },
        "sampling_note": (
            "The same per-class caps are applied independently to training "
            "and holdout data. Weighted metrics reflect this sampled class "
            "distribution, not natural network prevalence."
        ),
        "unseen_holdout_labels": unseen_holdout_labels,
        "detection_limitation_note": detection_limitation_note,
        "validation_caveat": (
            "No independent labeled network capture is available. The "
            "whole-source challenge has been inspected during development "
            "and must not be presented as a blind final test."
        ),
        "probability_note": (
            "Random Forest predict_proba scores are uncalibrated and must "
            "not be interpreted as calibrated incident probabilities."
        ),
        "decision_policy": {
            "review_score_threshold": REVIEW_SCORE_THRESHOLD,
            "higher_score_threshold": HIGHER_SCORE_THRESHOLD,
            "score_definition": (
                "Sum of raw predict_proba scores for all non-BENIGN classes."
            ),
            "status": "provisional_unvalidated",
            "threshold_note": (
                "The lower tier is a manual-review screening signal. The "
                "higher tier is a stronger raw model score, not a calibrated "
                "probability or confirmed incident. Thresholds require "
                "recalibration on independent, representative labeled traffic."
            )
        },
        "macro_f1_note": (
            "Macro F1 averages only labels with support in the relevant "
            "holdout; per-class entries include zero-support labels."
        ),
        "metrics": stratified_metrics,
        "attack_detection_metrics": stratified_attack_metrics,
        "review_candidate_metrics": attack_score_metrics(
            y_stratified_holdout.tolist(),
            stratified_assessments,
            REVIEW_SCORE_THRESHOLD
        ),
        "higher_score_candidate_metrics": attack_score_metrics(
            y_stratified_holdout.tolist(),
            stratified_assessments,
            HIGHER_SCORE_THRESHOLD
        )
    }

    print("\nStratified held-out evaluation:")
    print(json.dumps(model_report, indent=2))

    model_data = {
        "model": model,
        "feature_columns": feature_columns,
        "target_mapping": {
            str(label): str(label)
            for label in model.classes_
        },
        "model_type": "multiclass",
        "model_classes": [str(label) for label in model.classes_],
        "decision_policy": model_report["decision_policy"],
        "evaluation": model_report
    }

    evaluation_temp_path = EVALUATION_PATH.with_suffix(".json.tmp")
    with evaluation_temp_path.open("w", encoding="utf-8") as report_file:
        json.dump(model_report, report_file, indent=2)
        report_file.write("\n")

    joblib.dump(model_data, TEMP_MODEL_PATH)
    TEMP_MODEL_PATH.replace(MODEL_PATH)
    evaluation_temp_path.replace(EVALUATION_PATH)

    print("\nModel saved:", MODEL_PATH)
    print("Evaluation report saved:", EVALUATION_PATH)
    print("Supported attack categories:")
    for label in model.classes_:
        print("-", label)


# --------------------------------------------------
# PROGRAM ENTRY POINT
# --------------------------------------------------

if __name__ == "__main__":

    try:
        train_model()

    except Exception as error:

        print("\nMODEL TRAINING FAILED")
        print("Reason:", error)

        raise