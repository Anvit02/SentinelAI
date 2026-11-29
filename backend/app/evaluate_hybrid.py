"""Tune hybrid triage on one synthetic stream and evaluate on a separate stream."""

import json

import numpy as np
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from .anomaly_model import analyze_anomaly
from .classifier import classify
from .evaluate_detection import metrics
from .hybrid import THRESHOLD, WEIGHTS, outside_training_range
from .main import Base, Event, EventInput, detect, recent_failure_count
from .telemetry import generate_events


CALIBRATION_SEED = 27182
HOLDOUT_SEED = 16180
SAMPLE_COUNT = 2000


def collect(seed: int):
    engine = create_engine("sqlite://")
    signals, labels, outside = [], [], []
    try:
        Base.metadata.create_all(engine)
        with Session(engine) as db:
            for row in generate_events(SAMPLE_COUNT, seed):
                event = Event(id=row["sample_id"], **EventInput.model_validate(row["event"]).model_dump())
                db.add(event)
                db.flush()
                rules, _, _, _ = detect(event, db)
                count = recent_failure_count(event, db)
                anomaly = analyze_anomaly(event.type, event.failed_logins, count)
                classifier = classify(event.type, event.failed_logins, count)
                signals.append((rules, 100 * anomaly["anomaly_score"], 100 * classifier["score"]))
                labels.append(row["ground_truth"]["suspicious"])
                outside.append(outside_training_range(event.failed_logins, count))
    finally:
        engine.dispose()
    return np.array(signals), np.array(labels), np.array(outside)


def predictions(data, weights, threshold, review_outside=False):
    signals, _, outside = data
    alerts = (signals @ weights).round(2) >= threshold
    return alerts | outside if review_outside else alerts


def tune(data, candidates, review_outside=False):
    _, labels, _ = data
    positive_count = np.count_nonzero(labels)
    best_key = (-1.0, -1.0)
    best = None
    for weights in candidates:
        for threshold in range(2, 101, 2):
            alerts = predictions(data, weights, threshold, review_outside)
            true_positives = np.count_nonzero(alerts & labels)
            alert_count = np.count_nonzero(alerts)
            key = (
                2 * true_positives / (alert_count + positive_count),
                true_positives / alert_count if alert_count else 0.0,
            )
            if key > best_key:
                best_key, best = key, (weights, threshold)
    return best


def evaluate():
    calibration = collect(CALIBRATION_SEED)
    holdout = collect(HOLDOUT_SEED)
    strategies = {
        "rules_only": ([(1, 0, 0)], False),
        "ml_only": ([(0, a / 10, (10 - a) / 10) for a in range(11)], False),
        "hybrid": (
            [(r / 10, a / 10, (10 - r - a) / 10) for r in range(1, 9) for a in range(1, 10 - r)],
            True,
        ),
    }
    results = {}
    for name, (candidates, review_outside) in strategies.items():
        weights, threshold = tune(calibration, candidates, review_outside)
        alerts = predictions(holdout, weights, threshold, review_outside)
        results[name] = {
            "weights": weights,
            "threshold": threshold,
            **metrics(holdout[1].tolist(), alerts.tolist()),
        }
    return {
        "calibration_seed": CALIBRATION_SEED,
        "holdout_seed": HOLDOUT_SEED,
        "samples_per_seed": SAMPLE_COUNT,
        "holdout_positives": int(holdout[1].sum()),
        "holdout_outside_training_range": int(holdout[2].sum()),
        "configured_hybrid_matches_calibration": (
            results["hybrid"]["weights"] == WEIGHTS and results["hybrid"]["threshold"] == THRESHOLD
        ),
        "strategies": results,
    }


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
