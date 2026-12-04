from pathlib import Path
from zipfile import BadZipFile

import joblib
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as parquet
from openpyxl import load_workbook
from openpyxl.utils.exceptions import InvalidFileException

from ml.scoring import (
    HIGHER_SCORE_THRESHOLD,
    REVIEW_SCORE_THRESHOLD,
    assess_attack_probabilities
)


PROJECT_DIR = Path(__file__).resolve().parent.parent
MODEL_PATH = PROJECT_DIR / "models" / "cybershield_model.joblib"
ANALYSIS_CHUNK_SIZE = 50_000
MAX_JSON_UPLOAD_BYTES = 20 * 1024 * 1024
MAX_ANALYSIS_RECORDS = 1_000_000
MAX_THREAT_RECORDS = 1000
SUPPORTED_UPLOAD_EXTENSIONS = frozenset({
    ".csv",
    ".tsv",
    ".json",
    ".jsonl",
    ".ndjson",
    ".xlsx",
    ".parquet",
    ".log",
    ".txt"
})


def load_detection_bundle():
    if not MODEL_PATH.is_file():
        raise FileNotFoundError(
            "The trained CyberShield AI model was not found. "
            "Please train the model first."
        )

    saved_data = joblib.load(MODEL_PATH)
    if (
        not isinstance(saved_data, dict)
        or "model" not in saved_data
        or "feature_columns" not in saved_data
    ):
        raise ValueError("The saved model file has an invalid format.")

    model = saved_data["model"]
    feature_columns = saved_data["feature_columns"]
    if (
        not isinstance(feature_columns, list)
        or not feature_columns
        or len(feature_columns) != len(set(feature_columns))
    ):
        raise ValueError(
            "The saved model has an invalid or duplicate feature schema."
        )

    if not hasattr(model, "predict_proba"):
        raise ValueError(
            "The saved model does not support prediction probabilities. "
            "Please train the multiclass model again."
        )
    if not hasattr(model, "classes_") or len(model.classes_) == 0:
        raise ValueError("The saved model has no valid class schema.")

    target_mapping = saved_data.get("target_mapping", {})
    if not isinstance(target_mapping, dict):
        raise ValueError("The saved model has an invalid target mapping.")

    decision_policy = saved_data.get("decision_policy")
    if decision_policy is None:
        evaluation = saved_data.get("evaluation", {})
        decision_policy = (
            evaluation.get("decision_policy", {})
            if isinstance(evaluation, dict)
            else {}
        )
    if not isinstance(decision_policy, dict):
        raise ValueError("The saved model has an invalid decision policy.")
    review_threshold = float(
        decision_policy.get(
            "review_score_threshold",
            REVIEW_SCORE_THRESHOLD
        )
    )
    higher_score_threshold = float(
        decision_policy.get(
            "higher_score_threshold",
            HIGHER_SCORE_THRESHOLD
        )
    )
    if not 0.0 <= review_threshold < higher_score_threshold <= 1.0:
        raise ValueError("The saved model has invalid attack-score thresholds.")

    return (
        model,
        feature_columns,
        target_mapping,
        {
            "review_score_threshold": review_threshold,
            "higher_score_threshold": higher_score_threshold
        }
    )


def load_detection_model():
    model, feature_columns, target_mapping, _ = load_detection_bundle()
    return model, feature_columns, target_mapping


def safe_value(value):
    if pd.isna(value):
        return "N/A"

    if isinstance(value, np.integer):
        return int(value)

    if isinstance(value, np.floating):
        value = float(value)

    if isinstance(value, float):
        if not np.isfinite(value):
            return "N/A"
        if value.is_integer():
            return int(value)
        return round(value, 4)

    return str(value)


def find_column(columns, candidates):
    lookup = {
        str(column).strip().lower(): column
        for column in columns
    }

    for candidate in candidates:
        if candidate.lower() in lookup:
            return lookup[candidate.lower()]
    return None


def get_flow_details(row):
    field_candidates = {
        "source_ip": ["Source IP", "Src IP", "Source Address"],
        "destination_ip": ["Destination IP", "Dst IP", "Destination Address"],
        "source_port": ["Source Port", "Src Port"],
        "destination_port": ["Destination Port", "Dst Port"],
        "protocol": ["Protocol"],
        "timestamp": ["Timestamp", "Flow Timestamp"],
        "flow_duration": ["Flow Duration"],
        "total_fwd_packets": ["Total Fwd Packets"],
        "total_bwd_packets": ["Total Backward Packets"]
    }

    details = {}
    for field, candidates in field_candidates.items():
        column = find_column(row.index, candidates)
        details[field] = (
            safe_value(row[column])
            if column is not None
            else "N/A"
        )
    return details


def iter_uploaded_chunks(file_stream, filename):
    extension = Path(filename).suffix.lower()
    file_stream.seek(0)

    if extension == ".csv":
        yield from pd.read_csv(
            file_stream,
            chunksize=ANALYSIS_CHUNK_SIZE,
            low_memory=False,
            encoding="utf-8",
            encoding_errors="replace"
        )
        return

    if extension == ".tsv":
        yield from pd.read_csv(
            file_stream,
            sep="\t",
            chunksize=ANALYSIS_CHUNK_SIZE,
            low_memory=False,
            encoding="utf-8",
            encoding_errors="replace"
        )
        return

    if extension in {".jsonl", ".ndjson"}:
        yield from pd.read_json(
            file_stream,
            lines=True,
            chunksize=ANALYSIS_CHUNK_SIZE
        )
        return

    if extension == ".json":
        file_stream.seek(0, 2)
        if file_stream.tell() > MAX_JSON_UPLOAD_BYTES:
            raise ValueError(
                "JSON files over 20 MB are not accepted as a single document. "
                "Use JSON Lines (.jsonl) for larger flow datasets."
            )
        file_stream.seek(0)
        try:
            data = pd.read_json(file_stream)
        except ValueError:
            file_stream.seek(0)
            try:
                yield from pd.read_json(
                    file_stream,
                    lines=True,
                    chunksize=ANALYSIS_CHUNK_SIZE
                )
            except ValueError as error:
                raise ValueError(
                    "The JSON file is invalid. Use a JSON array/object or "
                    "one JSON record per line; save line-delimited data as "
                    ".jsonl."
                ) from error
            return

        for start in range(0, len(data), ANALYSIS_CHUNK_SIZE):
            yield data.iloc[start:start + ANALYSIS_CHUNK_SIZE]
        return

    if extension == ".xlsx":
        try:
            workbook = load_workbook(
                file_stream,
                read_only=True,
                data_only=True,
                keep_links=False
            )
        except (BadZipFile, InvalidFileException, OSError, ValueError) as error:
            raise ValueError("The uploaded Excel workbook is invalid.") from error

        try:
            rows = workbook.active.iter_rows(values_only=True)
            headers = next(rows, None)
            if headers is None:
                raise ValueError("The Excel workbook contains no rows.")
            columns = [
                str(value).strip() if value is not None else ""
                for value in headers
            ]
            records = []
            for row in rows:
                if not any(value is not None for value in row):
                    continue
                records.append(row)
                if len(records) >= ANALYSIS_CHUNK_SIZE:
                    yield pd.DataFrame(records, columns=columns)
                    records = []
            if records:
                yield pd.DataFrame(records, columns=columns)
        finally:
            workbook.close()
        return

    if extension == ".parquet":
        try:
            parquet_file = parquet.ParquetFile(file_stream)
            for batch in parquet_file.iter_batches(
                batch_size=ANALYSIS_CHUNK_SIZE
            ):
                yield batch.to_pandas()
        except (pa.ArrowException, OSError, ValueError) as error:
            raise ValueError("The uploaded Parquet file is invalid.") from error
        return

    if extension in {".log", ".txt"}:
        yield from pd.read_csv(
            file_stream,
            sep=None,
            engine="python",
            comment="#",
            chunksize=ANALYSIS_CHUNK_SIZE,
            encoding="utf-8",
            encoding_errors="replace"
        )
        return

    raise ValueError(
        "Unsupported file type. Use CSV, TSV, JSON/JSONL, Excel (.xlsx), "
        "Parquet, or a delimited log with the required flow features. "
        "Raw PCAP/PCAPNG and PDF files are not supported."
    )


def analyze_uploaded_file(file_stream, filename):
    extension = Path(filename).suffix.lower()
    if extension not in SUPPORTED_UPLOAD_EXTENSIONS:
        raise ValueError(
            "Unsupported file type. Use CSV, TSV, JSON/JSONL, Excel (.xlsx), "
            "Parquet, or a delimited log with the required flow features. "
            "Raw PCAP/PCAPNG and PDF files are not supported."
        )

    (
        model,
        feature_columns,
        target_mapping,
        decision_policy
    ) = load_detection_bundle()

    total_records = 0
    threats_detected = 0
    higher_score_candidates = 0
    benign_records = 0
    skipped_records = 0
    attack_counts = {}
    attack_confidence_totals = {}
    attack_confidence_counts = {}
    attack_higher_score_counts = {}
    attack_flow_samples = {}
    confidence_total = 0.0
    confidence_count = 0
    threat_records = []
    records_seen = 0

    for chunk in iter_uploaded_chunks(file_stream, filename):
        if chunk.empty:
            continue

        if records_seen + len(chunk) > MAX_ANALYSIS_RECORDS:
            raise ValueError(
                "The uploaded file exceeds the "
                f"{MAX_ANALYSIS_RECORDS:,}-record analysis limit. "
                "Split it into smaller files and try again."
            )
        records_seen += len(chunk)

        chunk.columns = chunk.columns.astype(str).str.strip()
        if chunk.columns.duplicated().any():
            raise ValueError(
                "The uploaded file contains duplicate column names."
            )

        original_rows = chunk.copy()
        label_column = next(
            (
                column for column in chunk.columns
                if column.lower() == "label"
            ),
            None
        )
        if label_column:
            chunk = chunk.drop(columns=[label_column])
        if "Fwd Header Length.1" in chunk.columns:
            chunk = chunk.drop(columns=["Fwd Header Length.1"])

        missing_features = [
            feature for feature in feature_columns
            if feature not in chunk.columns
        ]
        if missing_features:
            raise ValueError(
                "The uploaded file is missing required model features: "
                + ", ".join(missing_features[:8])
            )

        features = chunk.reindex(columns=feature_columns).copy()
        for column in feature_columns:
            features[column] = pd.to_numeric(
                features[column],
                errors="coerce"
            )
        features = features.replace([np.inf, -np.inf], np.nan)

        valid_rows = ~features.isna().all(axis=1)
        skipped_records += int((~valid_rows).sum())
        valid_features = features.loc[valid_rows]
        if valid_features.empty:
            continue

        valid_original_rows = original_rows.loc[valid_rows]
        probabilities = model.predict_proba(valid_features)
        assessments = assess_attack_probabilities(
            probabilities,
            model.classes_,
            target_mapping,
            decision_policy["review_score_threshold"],
            decision_policy["higher_score_threshold"]
        )
        first_record_number = total_records + 1
        total_records += len(assessments)

        for index, assessment in enumerate(assessments):
            mapped_prediction = assessment["attack_type"]
            score = assessment["attack_score"] * 100

            if assessment["tier"] == "below_threshold":
                benign_records += 1
                continue

            threats_detected += 1
            if assessment["tier"] == "higher_score":
                higher_score_candidates += 1
            attack_counts[mapped_prediction] = (
                attack_counts.get(mapped_prediction, 0) + 1
            )
            attack_higher_score_counts[mapped_prediction] = (
                attack_higher_score_counts.get(mapped_prediction, 0)
                + int(assessment["tier"] == "higher_score")
            )
            attack_confidence_totals[mapped_prediction] = (
                attack_confidence_totals.get(mapped_prediction, 0.0)
                + score
            )
            attack_confidence_counts[mapped_prediction] = (
                attack_confidence_counts.get(mapped_prediction, 0) + 1
            )
            confidence_total += score
            confidence_count += 1

            details = get_flow_details(
                valid_original_rows.iloc[index]
            )
            samples = attack_flow_samples.setdefault(
                mapped_prediction,
                []
            )
            if len(samples) < 3:
                samples.append({
                    "confidence": round(score, 2),
                    "details": details
                })

            if len(threat_records) < MAX_THREAT_RECORDS:
                threat_records.append({
                    "record_number": first_record_number + index,
                    "attack_type": mapped_prediction,
                    "confidence": round(score, 2),
                    "severity": (
                        "Higher-score candidate"
                        if assessment["tier"] == "higher_score"
                        else "Review candidate"
                    ),
                    "tier": assessment["tier"],
                    "details": details
                })

    if total_records == 0:
        raise ValueError(
            "The uploaded file contains no usable network-flow records."
        )

    attack_breakdown = []
    for attack_type, count in sorted(
        attack_counts.items(),
        key=lambda item: item[1],
        reverse=True
    ):
        category_count = attack_confidence_counts[attack_type]
        attack_breakdown.append({
            "attack_type": attack_type,
            "count": count,
            "percentage": round(
                count / threats_detected * 100,
                2
            ) if threats_detected else 0,
            "average_confidence": round(
                attack_confidence_totals[attack_type] / category_count,
                2
            ),
            "higher_score_count": attack_higher_score_counts.get(
                attack_type,
                0
            ),
            "flow_samples": attack_flow_samples.get(attack_type, [])
        })

    average_confidence = (
        confidence_total / confidence_count
        if confidence_count else 0
    )

    return {
        "total_records": total_records,
        "threats_detected": threats_detected,
        "benign_records": benign_records,
        "below_review_threshold": benign_records,
        "higher_score_candidates": higher_score_candidates,
        "review_score_threshold": decision_policy["review_score_threshold"],
        "higher_score_threshold": decision_policy["higher_score_threshold"],
        "skipped_records": skipped_records,
        "attack_breakdown": attack_breakdown,
        "threat_records": threat_records,
        "average_confidence": round(average_confidence, 2),
        "records_displayed": len(threat_records),
        "records_limit": MAX_THREAT_RECORDS
    }


def analyze_uploaded_csv(file_stream):
    return analyze_uploaded_file(file_stream, "upload.csv")
