"""Train and compare supervised suspicious sign-in classifiers."""

from functools import lru_cache

from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import GridSearchCV, GroupKFold
from xgboost import XGBClassifier

from .anomaly_model import features, telemetry_features
from .auth_model import AUTH_TYPES
from .model_registry import active_classifier


TRAIN_SEEDS = (42, 91, 173, 283)
HOLDOUT_SEED = 31415
TRAIN_SAMPLES_PER_SEED = 1000
HOLDOUT_SAMPLES = 2000
THRESHOLD = 0.5


@lru_cache(maxsize=1)
def select_classifier():
    active = active_classifier()
    if active is not None:
        manifest, model = active
        return manifest["selected_model"], model, manifest["cross_validation"]
    return train_classifier(TRAIN_SEEDS, TRAIN_SAMPLES_PER_SEED)


def train_classifier(seeds, samples_per_seed):
    samples, labels, groups = [], [], []
    for seed in seeds:
        for values, label in telemetry_features(samples_per_seed, seed):
            samples.append(values)
            labels.append(int(label))
            groups.append(seed)

    candidates = {
        "logistic_regression": (
            LogisticRegression(class_weight="balanced", max_iter=500),
            {"C": [0.1, 1.0, 10.0]},
        ),
        "random_forest": (
            RandomForestClassifier(n_estimators=80, class_weight="balanced", random_state=42),
            {"max_depth": [3, 6], "min_samples_leaf": [10, 30]},
        ),
        "xgboost": (
            XGBClassifier(n_estimators=60, scale_pos_weight=9, random_state=42, n_jobs=1),
            {"max_depth": [2, 4], "learning_rate": [0.05, 0.15]},
        ),
    }
    cv = GroupKFold(n_splits=len(seeds))
    results = {}
    winner, best = "", None
    for name, (estimator, grid) in candidates.items():
        search = GridSearchCV(estimator, grid, cv=cv, scoring="average_precision", error_score="raise")
        search.fit(samples, labels, groups=groups)
        results[name] = {"cv_average_precision": search.best_score_, "parameters": search.best_params_}
        if best is None or search.best_score_ > best.best_score_:
            winner, best = name, search
    return winner, best.best_estimator_, results


def classifier_version():
    active = active_classifier()
    return active[0]["version"] if active else "auth-classifier-v1"


def classifier_training():
    active = active_classifier()
    if active:
        return tuple(active[0]["training_seeds"]), active[0]["samples_per_seed"]
    return TRAIN_SEEDS, TRAIN_SAMPLES_PER_SEED


def classify(event_type: str, failed_logins: int, recent_failure_events: int) -> dict | None:
    if event_type not in AUTH_TYPES:
        return None
    name, model, _ = select_classifier()
    score = float(model.predict_proba([features(failed_logins, recent_failure_events)])[0, 1])
    return {
        "model": name,
        "model_version": classifier_version(),
        "score": round(score, 4),
        "threshold": THRESHOLD,
        "label": "suspicious" if score >= THRESHOLD else "routine",
    }


def evaluate_classifier() -> dict:
    from .evaluate_detection import metrics

    name, model, comparison = select_classifier()
    seeds, samples_per_seed = classifier_training()
    samples, labels = zip(*telemetry_features(HOLDOUT_SAMPLES, HOLDOUT_SEED))
    scores = model.predict_proba(samples)[:, 1]
    return {
        "training_seeds": seeds,
        "training_positives": sum(
            label for seed in seeds
            for _, label in telemetry_features(samples_per_seed, seed)
        ),
        "training_samples": len(seeds) * samples_per_seed,
        "cross_validation": comparison,
        "selected_model": name,
        "holdout": {
            "seed": HOLDOUT_SEED,
            "samples": len(labels),
            "positives": sum(labels),
            "threshold": THRESHOLD,
            **metrics(labels, [bool(score >= THRESHOLD) for score in scores]),
            "average_precision": average_precision_score(labels, scores),
            "roc_auc": roc_auc_score(labels, scores),
        },
    }


if __name__ == "__main__":
    import json

    print(json.dumps(evaluate_classifier(), indent=2))
