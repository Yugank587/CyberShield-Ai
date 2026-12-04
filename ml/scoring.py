import os

import numpy as np


def _read_threshold(name, default):
    value = os.getenv(name, str(default))
    try:
        threshold = float(value)
    except ValueError as error:
        raise RuntimeError(f"{name} must be a number between 0 and 1.") from error
    if not 0.0 <= threshold <= 1.0:
        raise RuntimeError(f"{name} must be a number between 0 and 1.")
    return threshold


REVIEW_SCORE_THRESHOLD = _read_threshold(
    "CYBERSHIELD_REVIEW_SCORE_THRESHOLD",
    0.20
)
HIGHER_SCORE_THRESHOLD = _read_threshold(
    "CYBERSHIELD_HIGHER_SCORE_THRESHOLD",
    0.65
)

if REVIEW_SCORE_THRESHOLD >= HIGHER_SCORE_THRESHOLD:
    raise RuntimeError(
        "CYBERSHIELD_REVIEW_SCORE_THRESHOLD must be lower than "
        "CYBERSHIELD_HIGHER_SCORE_THRESHOLD."
    )


def assess_attack_probabilities(
    probabilities,
    classes,
    target_mapping=None,
    review_threshold=REVIEW_SCORE_THRESHOLD,
    higher_score_threshold=HIGHER_SCORE_THRESHOLD
):
    """Return review tiers using the raw probability mass of attack classes."""
    values = np.asarray(probabilities, dtype=float)
    labels = [str(label) for label in classes]
    target_mapping = target_mapping or {}

    if values.ndim == 1:
        values = values.reshape(1, -1)
    if values.ndim != 2 or values.shape[1] != len(labels):
        raise ValueError("Model probabilities do not match the model classes.")
    if not np.isfinite(values).all() or (values < 0).any() or (values > 1).any():
        raise ValueError("Model probabilities must be finite values from 0 to 1.")
    if not np.allclose(values.sum(axis=1), 1.0, atol=1e-5):
        raise ValueError("Model probabilities must sum to 1 for each record.")
    if not 0.0 <= review_threshold < higher_score_threshold <= 1.0:
        raise ValueError("Attack review thresholds must satisfy 0 <= review < alert <= 1.")

    mapped_labels = [
        str(target_mapping.get(label, label))
        for label in labels
    ]
    attack_indices = [
        index
        for index, label in enumerate(mapped_labels)
        if label.upper() != "BENIGN"
    ]
    if not attack_indices:
        raise ValueError("The model has no non-BENIGN classes.")

    results = []
    for row in values:
        attack_score = float(row[attack_indices].sum())
        best_attack_index = max(attack_indices, key=lambda index: row[index])
        if attack_score >= higher_score_threshold:
            tier = "higher_score"
        elif attack_score >= review_threshold:
            tier = "review"
        else:
            tier = "below_threshold"
        results.append({
            "attack_score": min(max(attack_score, 0.0), 1.0),
            "attack_type": mapped_labels[best_attack_index],
            "tier": tier
        })

    return results
