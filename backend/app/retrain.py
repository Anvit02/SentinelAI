"""Retrain and evaluate a candidate classifier, record an MLflow run and versioned artifact."""

import argparse
import json
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory

import joblib
import sklearn
from sklearn.metrics import average_precision_score, roc_auc_score

from .anomaly_model import telemetry_features
from .classifier import HOLDOUT_SEED, HOLDOUT_SAMPLES, THRESHOLD, TRAIN_SEEDS, TRAIN_SAMPLES_PER_SEED, train_classifier
from .evaluate_detection import metrics
from .model_registry import digest


def retrain(output: Path, seeds=TRAIN_SEEDS, samples_per_seed=TRAIN_SAMPLES_PER_SEED):
    from mlflow import MlflowClient

    if len(set(seeds)) != len(seeds) or len(seeds) < 3 or HOLDOUT_SEED in seeds or samples_per_seed < 500:
        raise ValueError("Use at least three unique training seeds excluding the holdout, and at least 500 samples per seed.")
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    name, model, comparison = train_classifier(seeds, samples_per_seed)
    features, labels = zip(*telemetry_features(HOLDOUT_SAMPLES, HOLDOUT_SEED))
    scores = model.predict_proba(features)[:, 1]
    evaluation = {**metrics(labels, [bool(score >= THRESHOLD) for score in scores]),
                  "average_precision": float(average_precision_score(labels, scores)),
                  "roc_auc": float(roc_auc_score(labels, scores))}
    with TemporaryDirectory(dir=output) as temp:
        candidate = Path(temp) / "classifier.joblib"
        joblib.dump(model, candidate, compress=3)
        checksum = digest(candidate)
        version_key = hashlib.sha256(json.dumps({"artifact": checksum, "seeds": list(seeds), "samples": samples_per_seed}, sort_keys=True).encode()).hexdigest()
        version = f"auth-classifier-{version_key[:16]}"
        directory = output / version
        directory.mkdir(exist_ok=True)
        artifact = directory / candidate.name
        if artifact.exists() and digest(artifact) != checksum:
            raise RuntimeError("Model version collision")
        if not artifact.exists():
            candidate.replace(artifact)
    client = MlflowClient(tracking_uri="sqlite:///" + (output / "experiments.db").as_posix())
    experiment = client.get_experiment_by_name("SentinelAI-authentication")
    experiment_id = experiment.experiment_id if experiment else client.create_experiment(
        "SentinelAI-authentication", artifact_location=(output / "mlflow-artifacts").as_uri())
    run = client.create_run(experiment_id, tags={"model_version": version, "dataset": "synthetic-telemetry", "candidate": "true"})
    run_id = run.info.run_id
    manifest = {"version": version, "sha256": checksum, "selected_model": name,
                "training_seeds": list(seeds), "samples_per_seed": samples_per_seed,
                "holdout_seed": HOLDOUT_SEED, "holdout_samples": HOLDOUT_SAMPLES,
                "sklearn_version": sklearn.__version__, "threshold": THRESHOLD, "cross_validation": comparison,
                "holdout": evaluation, "mlflow_run_id": run_id}
    path = directory / "manifest.json"
    try:
        for key, value in {"training_seeds": json.dumps(list(seeds)), "samples_per_seed": samples_per_seed,
                           "holdout_seed": HOLDOUT_SEED, "selected_model": name, "threshold": THRESHOLD}.items():
            client.log_param(run_id, key, value)
        for key, value in evaluation.items():
            if value is not None:
                client.log_metric(run_id, key, float(value))
        for candidate_name, results in comparison.items():
            client.log_metric(run_id, candidate_name + "_cv_ap", results["cv_average_precision"])
        client.log_artifact(run_id, str(artifact))
        client.log_dict(run_id, manifest, "manifest.json")
        client.set_terminated(run_id, "FINISHED")
        if not path.exists():
            with TemporaryDirectory(dir=directory) as temp:
                pending = Path(temp) / "manifest.json"
                pending.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
                pending.replace(path)
    except Exception:
        client.set_terminated(run_id, "FAILED")
        raise
    return {"manifest": str(path), "run_id": run_id, "version": version, "holdout": evaluation}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("model-runs"))
    parser.add_argument("--seeds", type=int, nargs="+", default=TRAIN_SEEDS)
    parser.add_argument("--samples-per-seed", type=int, default=TRAIN_SAMPLES_PER_SEED)
    args = parser.parse_args()
    print(json.dumps(retrain(args.output, args.seeds, args.samples_per_seed), indent=2))


if __name__ == "__main__":
    main()
