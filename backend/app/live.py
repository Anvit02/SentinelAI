"""Opt-in continuous synthetic telemetry for the local demonstration."""

import asyncio
from datetime import datetime, timezone
from random import SystemRandom

from starlette.concurrency import run_in_threadpool

from .telemetry import generate_events


class TelemetrySimulator:
    interval_seconds = 5

    def __init__(self):
        self.task = None
        self.stop_event = None
        self.generated = 0
        self.error = None

    def state(self):
        active = self.task is not None and not self.task.done()
        stopping = active and self.stop_event.is_set()
        return {
            "running": active and not stopping,
            "stopping": stopping,
            "generated": self.generated,
            "interval_seconds": self.interval_seconds,
            "error": self.error,
        }

    def start(self, ingest):
        if self.task is None or self.task.done():
            self.stop_event = asyncio.Event()
            self.generated = 0
            self.error = None
            self.task = asyncio.create_task(self.run(ingest))
        return self.state()

    async def stop(self):
        if self.task is not None and not self.task.done():
            self.stop_event.set()
            await self.task
        return self.state()

    async def run(self, ingest):
        stream = generate_events(1_000_000, SystemRandom().randrange(2**32))
        try:
            while not self.stop_event.is_set():
                event = next(stream)["event"]
                event["occurred_at"] = datetime.now(timezone.utc).isoformat()
                if self.generated % 5 == 0:
                    # Periodic synthetic high-risk scenario makes the live alert
                    # workflow observable even during a short demo.
                    event.update(type="impossible_travel", failed_logins=37, privileged_token=True)
                await run_in_threadpool(ingest, event)
                self.generated += 1
                try:
                    await asyncio.wait_for(self.stop_event.wait(), timeout=self.interval_seconds)
                except TimeoutError:
                    pass
        except Exception:
            self.error = "Synthetic event generation stopped after an ingestion error."


simulator = TelemetrySimulator()
