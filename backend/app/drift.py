"""Monitor feature distribution shifts against the selected classifier training data."""

from bisect import bisect_right
from functools import lru_cache
from math import expm1, log
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from .anomaly_model import telemetry_features, MODEL_VERSION as ANOMALY_VERSION
from .auth_model import MODEL_VERSION as AUTH_VERSION
from .classifier import classifier_training, classifier_version
from .database import Event, EventAssessment

FEATURE_BINS = {"failed_logins": (1, 5, 10, 20, 31), "recent_failure_events": (1, 2, 4, 8, 16)}
MIN_SAMPLE = 30


def histogram(values, boundaries):
    counts = [0] * (len(boundaries) + 1)
    for value in values:
        counts[bisect_right(boundaries, value)] += 1
    return counts


def population_stability(reference, observed):
    # Laplace smoothing makes the statistic finite when a bin has no samples.
    expected_total, observed_total = sum(reference) + len(reference), sum(observed) + len(observed)
    expected = [(count + 1) / expected_total for count in reference]
    actual = [(count + 1) / observed_total for count in observed]
    return sum((b - a) * log(b / a) for a, b in zip(expected, actual, strict=True))


@lru_cache(maxsize=1)
def reference_histograms():
    seeds, count = classifier_training()
    features = [values for seed in seeds for values, _ in telemetry_features(count, seed)]
    return {name: histogram((round(expm1(row[index])) for row in features), bins)
            for index, (name, bins) in enumerate(FEATURE_BINS.items())}


def model_info():
    seeds, samples_per_seed = classifier_training()
    return {"classifier": classifier_version(), "anomaly": ANOMALY_VERSION, "authentication": AUTH_VERSION,
            "training_seeds": seeds, "samples_per_seed": samples_per_seed}


def drift_report(db: Session, hours: int):
    reference = reference_histograms()
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=hours)
    rows = db.scalars(select(EventAssessment.analysis).join(Event, Event.id == EventAssessment.event_id)
                      .where(Event.occurred_at >= since, Event.occurred_at <= now).order_by(Event.occurred_at.desc()).limit(10000))
    samples = [row["anomaly_analysis"]["features"] for row in rows
               if row.get("anomaly_analysis") and row.get("threat_classification")
               and row["threat_classification"].get("model_version") == classifier_version()]
    features = {}
    for name, bins in FEATURE_BINS.items():
        observed = histogram((sample[name] for sample in samples), bins)
        psi = population_stability(reference[name], observed) if len(samples) >= MIN_SAMPLE else None
        status = "insufficient_data" if psi is None else "drift" if psi >= 0.25 else "watch" if psi >= 0.1 else "stable"
        features[name] = {"bins": bins, "reference": reference[name], "observed": observed,
                          "psi": None if psi is None else round(psi, 4), "status": status}
    return {"classifier": classifier_version(), "hours": hours, "samples": len(samples),
            "minimum_samples": MIN_SAMPLE, "features": features}
