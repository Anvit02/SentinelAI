import time

from fastapi.testclient import TestClient

from app.main import app


def test_live_ingestion_alerts_and_dashboard():
    with TestClient(app) as client:
        before = client.get("/api/stats").json()
        payload = {"user": "live-qa@example.test", "country": "US", "ip": "192.0.2.81"}
        with client.websocket_connect("/ws/events") as socket:
            initial = socket.receive_json()
            assert initial["counts"]["events"] == before["events"]
            routine = client.post("/api/events", json={**payload, "type": "normal_login"}).json()
            alert = client.post("/api/events", json={
                **payload, "type": "impossible_travel", "failed_logins": 37, "privileged_token": True,
            }).json()
            for _ in range(3):
                message = socket.receive_json()
                if message["counts"]["events"] == before["events"] + 2:
                    break
            assert message["counts"]["events"] == before["events"] + 2
            assert message["counts"]["alerts"] == before["alerts"] + 1

        feed = client.get("/api/event-feed", params={"search": payload["user"], "page_size": 1}).json()
        assert feed["total"] == 2
        assert len(feed["items"]) == 1
        assert feed["items"][0]["id"] == alert["id"]
        assert feed["items"][0]["assessment"]["alert"] is True
        second = client.get("/api/event-feed", params={"search": payload["user"], "page_size": 1, "page": 2}).json()
        assert second["items"][0]["id"] == routine["id"]
        assert second["items"][0]["assessment"]["alert"] is False
        filtered = client.get("/api/event-feed", params={
            "search": payload["ip"], "event_type": "impossible_travel", "alerts_only": True,
        }).json()
        assert filtered["total"] == 1 and filtered["items"][0]["id"] == alert["id"]
        assert client.get("/api/event-feed", params={"search": "nonexistent-qa-user"}).json()["total"] == 0
        assert client.get("/api/event-feed?page_size=101").status_code == 422

        investigations = client.get("/api/investigation-feed").json()
        report = next(item for item in investigations if item["event_id"] == alert["id"])
        assert report["status"] == "awaiting_human_review"
        assert client.post(f"/api/investigations/{alert['id']}").json()["id"] == report["id"]
        export = client.get(f"/api/investigations/{report['id']}/export")
        assert export.status_code == 200 and "attachment;" in export.headers["content-disposition"]
        assert export.json()["event"]["id"] == alert["id"]
        assert export.json()["investigation"]["auto_actions_executed"] is False
        assert client.get("/api/investigations/missing/export").status_code == 404
        analytics = client.get("/api/dashboard/analytics?hours=6").json()
        assert len(analytics["trend"]) == 6
        account = next(row for row in analytics["users"] if row["user"] == payload["user"])
        assert account == {"user": payload["user"], "events": 2, "failed_logins": 37, "alerts": 1}


def test_simulator_start_stop_is_idempotent():
    with TestClient(app) as client:
        before = client.get("/api/stats").json()["events"]
        assert client.post("/api/simulator/start").json()["running"] is True
        assert client.post("/api/simulator/start").json()["running"] is True
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if client.get("/api/simulator").json()["generated"] >= 1:
                    break
                time.sleep(0.1)
            assert client.get("/api/simulator").json()["generated"] >= 1
        finally:
            stopped = client.post("/api/simulator/stop").json()
        assert stopped["running"] is False
        assert client.get("/api/stats").json()["events"] > before
        assert client.post("/api/simulator/stop").json() == stopped
