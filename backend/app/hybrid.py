"""Advisory hybrid risk scoring and two-feature classifier explanations."""

from functools import lru_cache
from itertools import islice

from .anomaly_model import features, telemetry_features
from .classifier import classifier_training, select_classifier


WEIGHTS = (0.1, 0.1, 0.8)
THRESHOLD = 82
REVIEW_MARGIN = 5
FEATURE_NAMES = ("failed_logins", "recent_failure_events")


def blend(rule_score: float, anomaly_score: float, classifier_score: float, weights=WEIGHTS) -> float:
    return sum(
        value * weight for value, weight in zip(
            (rule_score, 100 * anomaly_score, 100 * classifier_score), weights, strict=True
        )
    )


@lru_cache(maxsize=1)
def reference_distribution():
    background = []
    bounds = [0.0, 0.0]
    seeds, samples_per_seed = classifier_training()
    for seed in seeds:
        rows = list(telemetry_features(samples_per_seed, seed))
        values = [sample for sample, _ in rows]
        background.extend(islice(values, 0, None, 16))
        bounds = [max(current, max(column)) for current, column in zip(bounds, zip(*values))]
    return background, bounds


@lru_cache(maxsize=1024)
def classifier_shap(failed_logins: int, recent_failure_events: int) -> tuple[float, float, float]:
    """Exact two-feature interventional SHAP on the classifier score scale."""
    _, model, _ = select_classifier()
    background, _ = reference_distribution()
    first, second = features(failed_logins, recent_failure_events)
    count = len(background)
    scenarios = (
        background
        + [(first, ref_second) for _, ref_second in background]
        + [(ref_first, second) for ref_first, _ in background]
        + [(first, second)]
    )
    scores = model.predict_proba(scenarios)[:, 1]
    base = float(scores[:count].mean())
    first_only = float(scores[count:2 * count].mean())
    second_only = float(scores[2 * count:-1].mean())
    complete = float(scores[-1])
    return (
        base,
        ((first_only - base) + (complete - second_only)) / 2,
        ((second_only - base) + (complete - first_only)) / 2,
    )


def outside_training_range(failed_logins: int, recent_failure_events: int) -> bool:
    _, bounds = reference_distribution()
    return any(
        value > bound for value, bound in zip(features(failed_logins, recent_failure_events), bounds)
    )


def assess(rule_score: int, anomaly: dict | None, classification: dict | None) -> dict:
    if anomaly is None or classification is None:
        return {
            "mode": "rules_only",
            "score": rule_score,
            "reasons": ["ML signals are available for authentication events."],
        }

    inputs = anomaly["features"]
    failed_logins = inputs["failed_logins"]
    recent_failures = inputs["recent_failure_events"]
    if outside_training_range(failed_logins, recent_failures):
        return {
            "mode": "hybrid",
            "score": None,
            "threshold": THRESHOLD,
            "decision": "review_required",
            "out_of_distribution": True,
            "reasons": ["An input exceeds the observed synthetic training range."],
            "component_points": None,
            "classifier_explanation": None,
        }

    anomaly_score = anomaly["anomaly_score"]
    classifier_score = classification["score"]
    score = round(blend(rule_score, anomaly_score, classifier_score), 2)
    reasons = []
    if abs(score - THRESHOLD) <= REVIEW_MARGIN:
        reasons.append("The hybrid score is close to the review threshold.")
    if anomaly["flagged"] != (classification["label"] == "suspicious"):
        reasons.append("The anomaly detector and classifier disagree.")

    base, *contributions = classifier_shap(failed_logins, recent_failures)
    return {
        "mode": "hybrid",
        "score": score,
        "threshold": THRESHOLD,
        "decision": "flagged" if score >= THRESHOLD else "below_threshold",
        "out_of_distribution": False,
        "reasons": reasons,
        "component_points": dict(zip(
            ("rules", "anomaly", "classifier"),
            (round(rule_score * WEIGHTS[0], 2),
             round(100 * anomaly_score * WEIGHTS[1], 2),
             round(100 * classifier_score * WEIGHTS[2], 2)),
        )),
        "classifier_explanation": {
            "baseline": round(base, 6),
            "contributions": dict(zip(FEATURE_NAMES, (round(value, 6) for value in contributions))),
        },
    }
