"""Opt-in, checksum-verified classifier artifacts created by our retraining CLI."""

import hashlib
import json
import os
from functools import lru_cache
from pathlib import Path

import joblib
import sklearn


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


@lru_cache(maxsize=1)
def active_classifier():
    configured = os.getenv("SENTINEL_CLASSIFIER_MANIFEST")
    if not configured:
        return None
    path = Path(configured)
    manifest = json.loads(path.read_text(encoding="utf-8"))
    artifact = path.with_name("classifier.joblib")
    if manifest["sha256"] != digest(artifact) or manifest["sklearn_version"] != sklearn.__version__:
        raise RuntimeError("Classifier artifact checksum or scikit-learn version does not match manifest.")
    # The operator must supply a trusted locally generated artifact. Pickle loading
    # is never exposed through an HTTP endpoint or accepting user uploads.
    return manifest, joblib.load(artifact)
