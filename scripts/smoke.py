"""Container integration checks. Run only against a disposable demo database."""
import argparse
import os
import time

import httpx
import websockets.sync.client
import base64


def check(url):
    analyst = ("analyst", os.environ["SENTINEL_ANALYST_PASSWORD"])
    viewer = ("viewer", os.environ["SENTINEL_VIEWER_PASSWORD"])
    with httpx.Client(base_url=url, auth=analyst, timeout=30, trust_env=False) as client:
        assert client.get("/api/health").json()["version"] == "0.9.0"
        assert 'script' in client.get("/").text
        assert client.get("/api/session").json()["role"] == "analyst"
        assert client.get("/api/events", auth=viewer).status_code == 200
        assert httpx.get(url + "/api/events", timeout=10, trust_env=False).status_code == 401
        assert client.post("/api/simulator/start", auth=viewer).status_code == 403
        before = client.get("/api/stats").json()
        encoded = base64.b64encode(":".join(analyst).encode()).decode()
        with websockets.sync.client.connect(url.replace("http://", "ws://").replace("https://", "wss://") + "/ws/events",
                additional_headers={"Authorization": "Basic " + encoded}, origin=url, open_timeout=10) as socket:
            import json
            assert json.loads(socket.recv(timeout=5))["counts"]["events"] == before["events"]
            response = client.post("/api/events", json={"user": "container-qa@example.test", "country": "US", "ip": "192.0.2.81",
                                   "type": "impossible_travel", "failed_logins": 37, "privileged_token": True})
            response.raise_for_status()
            event = response.json()
            change = json.loads(socket.recv(timeout=10))
            assert change["counts"]["events"] == before["events"] + 1
            assert change["counts"]["alerts"] == before["alerts"] + 1
        report = client.post("/api/investigations/" + event["id"]).json()
        assert report["risk_score"] >= 90
        assert client.post("/api/investigations/" + event["id"]).json()["id"] == report["id"]
        endpoint = "/api/investigations/" + report["id"]
        assert client.patch(endpoint, json={"status": "resolved"}, auth=viewer).status_code == 403
        assert client.patch(endpoint, json={"status": "resolved"}).status_code == 200
        assert client.get(endpoint).json()["status"] == "resolved"
        export = client.get(endpoint + "/export", auth=viewer)
        assert export.json()["event"]["id"] == event["id"] and "attachment;" in export.headers["content-disposition"]
        assert client.get("/api/models/drift").status_code == 200
        assert client.get("/api/metrics").json()["requests"]
        assert client.post("/api/simulator/start").json()["running"]
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if client.get("/api/simulator").json()["generated"]:
                    break
                time.sleep(0.25)
            assert client.get("/api/simulator").json()["generated"] > 0
        finally:
            assert not client.post("/api/simulator/stop").json()["running"]
    print("PASS: container dashboard, authentication, roles, WebSocket, ingestion, alerts, report reuse, persistence, export, drift, metrics, simulator")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    check(parser.parse_args().url)
