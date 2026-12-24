import base64
from datetime import datetime, timezone, timedelta

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import Event, Investigation, ActionDecision, IntegrityArchive
from app.drift import histogram, population_stability, drift_report
from app.main import app, engine
from app.migrations import upgrade_database
from pathlib import Path


def test_legacy_migration_archives_duplicates(tmp_path):
    legacy = create_engine("sqlite:///" + (tmp_path / "legacy.db").as_posix())
    config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    with legacy.connect() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "0001_baseline")
        connection.execute(text("DROP TABLE alembic_version"))
        connection.commit()
    now = datetime.now(timezone.utc)
    with Session(legacy) as db:
        db.add(Event(id="evt-old", user="migration@example.test", type="normal_login", ip="192.0.2.10",
                     country="US", failed_logins=0, privileged_token=False, description="", occurred_at=now))
        for case_id, timestamp in (("old", now - timedelta(days=1)), ("new", now)):
            db.add(Investigation(id=case_id, event_id="evt-old", risk_score=0, severity="low",
                                 status="resolved", evidence=[], recommended_actions=["Review"], created_at=timestamp))
        db.flush()
        db.add(ActionDecision(investigation_id="old", action_index=0, decision="approved", decided_at=now))
        db.commit()
    upgrade_database(legacy)
    upgrade_database(legacy)
    with Session(legacy) as db:
        assert [row.id for row in db.scalars(select(Investigation))] == ["new"]
        assert db.get(ActionDecision, ("new", 0)).decision == "approved"
        assert len(db.scalars(select(IntegrityArchive)).all()) == 2
        db.add(Investigation(id="duplicate", event_id="evt-old", risk_score=0, severity="low", status="resolved",
                             evidence=[], recommended_actions=[], created_at=now))
        with pytest.raises(IntegrityError):
            db.commit()
    legacy.dispose()


def auth(role, password):
    return {"Authorization": "Basic " + base64.b64encode(f"{role}:{password}".encode()).decode()}


def test_auth_and_access_control(monkeypatch):
    monkeypatch.setenv("SENTINEL_AUTH_REQUIRED", "true")
    monkeypatch.setenv("SENTINEL_ANALYST_PASSWORD", "test-analyst-password-only")
    monkeypatch.setenv("SENTINEL_VIEWER_PASSWORD", "test-viewer-password-only")
    analyst = auth("analyst", "test-analyst-password-only")
    viewer = auth("viewer", "test-viewer-password-only")
    with TestClient(app) as client:
        assert client.get("/api/health").json()["version"] == "0.9.0"
        assert client.get("/api/events").status_code == 401
        assert client.get("/api/events", headers=auth("analyst", "wrong")).status_code == 401
        assert client.get("/api/session", headers=viewer).json()["role"] == "viewer"
        assert client.get("/api/events", headers=viewer).status_code == 200
        assert client.post("/api/simulator/start", headers=viewer).status_code == 403
        assert client.post("/api/investigations/evt-001", headers=viewer).status_code == 403
        assert client.post("/api/investigations/evt-001", headers={**analyst, "Origin": "https://attacker.invalid"}).status_code == 403
        report = client.post("/api/investigations/evt-001", headers=analyst).json()
        assert client.get(f"/api/investigations/{report['id']}/export", headers=viewer).status_code == 200
        assert client.patch(f"/api/investigations/{report['id']}", json={"status": "resolved"}, headers=viewer).status_code == 403
        with client.websocket_connect("/ws/events", headers=viewer) as socket:
            assert socket.receive_json()["type"] == "dashboard_changed"
        from starlette.websockets import WebSocketDisconnect
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws/events"):
                pass
        observed = client.get("/api/metrics", headers=analyst).json()["requests"]
        assert observed["GET /api/events"]["requests"] >= 1
        assert "evt-001" not in str(observed)


def test_drift_reports_and_model_metadata():
    assert histogram([0, 1, 5], (1, 5)) == [1, 1, 1]
    assert population_stability([10, 20, 10], [10, 20, 10]) == 0
    assert population_stability([100, 0], [0, 100]) > 0.25
    with TestClient(app) as client:
        assert client.get("/api/models").json()["classifier"] == "auth-classifier-v1"
        report = client.get("/api/models/drift?hours=24").json()
        assert set(report["features"]) == {"failed_logins", "recent_failure_events"}
        assert client.get("/api/models/drift?hours=169").status_code == 422
        with Session(engine) as db:
            empty = drift_report(db, 1)
            if empty["samples"] < empty["minimum_samples"]:
                assert all(feature["status"] == "insufficient_data" for feature in empty["features"].values())
