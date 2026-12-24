import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


test_directory = TemporaryDirectory(prefix="sentinelai-tests-")
database = Path(test_directory.name) / "test.db"
os.environ["DATABASE_URL"] = "sqlite:///" + database.as_posix()
os.environ["SENTINEL_COPILOT_LOCAL_MODEL"] = ""
os.environ["SENTINEL_AUTH_REQUIRED"] = "false"
os.environ.pop("SENTINEL_CLASSIFIER_MANIFEST", None)


def pytest_sessionfinish():
    module = sys.modules.get("app.main")
    if module is not None:
        module.engine.dispose()
    test_directory.cleanup()
