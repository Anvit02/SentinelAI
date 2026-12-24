
import os
import asyncio
from collections import defaultdict
from hashlib import sha256
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi import FastAPI, Depends, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import (
    select,
    func,
    or_,
    text,
)
from sqlalchemy.orm import (
    Session,
)
from sqlalchemy.exc import IntegrityError

from .copilot import Decision, Question, ask, ask_knowledge, blocked_request, provider_enabled, provider_name
from .knowledge import knowledge_query
from .live import simulator

# ============================================================
# DATABASE CONFIGURATION
# ============================================================

from .database import Base, Event, Investigation, ActionDecision, EventAssessment, SessionLocal, engine, get_db
from .migrations import upgrade_database
from .service import ServiceMiddleware, credentials, request_metrics
from .drift import model_info, drift_report
from .model_registry import active_classifier


# ============================================================
# PYDANTIC SCHEMAS
# ============================================================

from .schemas import EventInput, StatusInput
from .detection import serialize_event, serialize_investigation, compute_analysis, recent_failure_count, detect


# ============================================================
# DEMO SECURITY EVENTS
# ============================================================

SEEDS = [
    dict(
        id="evt-001",
        user="alex@example.test",
        type="impossible_travel",
        ip="198.51.100.24",
        country="RU",
        failed_logins=37,
        privileged_token=True,
        description=(
            "Rapid geo-change with privileged token creation"
        ),
    ),
    dict(
        id="evt-002",
        user="jordan@example.test",
        type="brute_force",
        ip="203.0.113.10",
        country="US",
        failed_logins=22,
        privileged_token=False,
        description="Repeated failed authentication attempts",
    ),
    dict(
        id="evt-003",
        user="sam@example.test",
        type="normal_login",
        ip="192.0.2.8",
        country="US",
        failed_logins=0,
        privileged_token=False,
        description="Successful login from known location",
    ),
    dict(
        id="evt-004",
        user="taylor@example.test",
        type="token_creation",
        ip="203.0.113.55",
        country="US",
        failed_logins=3,
        privileged_token=True,
        description="Privileged token created after failed logins",
    ),
]


def seed(db: Session):
    count = db.scalar(
        select(func.count()).select_from(Event)
    )

    if count == 0:
        for item in SEEDS:
            db.add(
                Event(
                    **item,
                    occurred_at=datetime.now(timezone.utc)
                )
            )

        db.commit()


# ============================================================
# APPLICATION LIFESPAN
# ============================================================

@asynccontextmanager
async def lifespan(app: FastAPI):

    credentials()
    active_classifier()
    upgrade_database(engine)

    with SessionLocal() as db:
        seed(db)

    try:
        yield
    finally:
        await simulator.stop()


app = FastAPI(
    title="SentinelAI",
    version="0.9.0",
    lifespan=lifespan
)


# ============================================================
# CORS CONFIGURATION
# ============================================================

app.add_middleware(ServiceMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_methods=[
        "GET",
        "POST",
        "PATCH",
    ],
    allow_headers=["*"],
)


# ============================================================
# HEALTH CHECK
# ============================================================

@app.get("/api/health")
def health():
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except Exception:
        raise HTTPException(status_code=503, detail="Database unavailable")
    return {
        "status": "ok",
        "version": app.version
    }


# ============================================================
# EVENT ENDPOINTS
# ============================================================

@app.get("/api/session")
def session_info(request: Request):
    return {"role": request.state.role, "authentication_required": credentials() is not None}


@app.get("/api/metrics")
def service_metrics():
    return {"requests": request_metrics()}


@app.get("/api/models")
def models():
    return model_info()


@app.get("/api/models/drift")
def model_drift(hours: int = Query(24, ge=1, le=168), db: Session = Depends(get_db)):
    return drift_report(db, hours)


@app.get("/api/events")
def list_events(
    db: Session = Depends(get_db)
):
    events = db.scalars(
        select(Event)
        .order_by(Event.occurred_at.desc())
        .limit(200)
    ).all()

    return [
        serialize_event(e)
        for e in events
    ]


@app.get("/api/events/{event_id}")
def event_detail(
    event_id: str,
    db: Session = Depends(get_db)
):
    e = db.get(Event, event_id)

    if not e:
        raise HTTPException(
            status_code=404,
            detail="Event not found"
        )

    return serialize_event(e)


@app.post("/api/events", status_code=201)
def ingest_event(
    payload: EventInput,
    db: Session = Depends(get_db)
):
    occurred_at = payload.occurred_at or datetime.now(timezone.utc)
    if occurred_at.tzinfo is None:
        occurred_at = occurred_at.replace(tzinfo=timezone.utc)
    e = Event(
        id="evt-" + uuid4().hex[:12],
        **payload.model_dump(
            exclude={"occurred_at"}
        ),
        occurred_at=occurred_at.astimezone(timezone.utc),
    )

    db.add(e)
    db.flush()
    score, severity, evidence, actions = detect(e, db)
    analysis = compute_analysis(e, score, db)
    alert = severity in {"high", "critical"} or analysis["hybrid_risk"].get("decision") in {
        "flagged", "review_required",
    }
    db.add(EventAssessment(
        event_id=e.id, rule_score=score, severity=severity, alert=alert, analysis=analysis,
        evidence=evidence, recommended_actions=actions,
    ))
    if alert:
        db.add(build_investigation(e, score, severity, evidence, actions))
    db.commit()

    return serialize_event(e)


# ============================================================
# INVESTIGATION ENDPOINTS
# ============================================================

@app.post("/api/investigations/{event_id}")
def run_investigation(
    event_id: str,
    db: Session = Depends(get_db)
):
    e = db.get(Event, event_id)

    if not e:
        raise HTTPException(
            status_code=404,
            detail="Event not found"
        )

    # Check whether this event has already been investigated.
    existing = db.scalars(
        select(Investigation)
        .where(
            Investigation.event_id == event_id
        )
        .order_by(
            Investigation.created_at.desc()
        )
    ).first()

    # Reuse the latest existing report.
    if existing:
        return serialize_investigation(existing, e, db)

    # Run the threat detection engine.
    assessment = db.get(EventAssessment, event_id)
    if assessment is None:
        score, severity, evidence, actions = detect(e, db)
    else:
        score, severity = assessment.rule_score, assessment.severity
        evidence, actions = assessment.evidence, assessment.recommended_actions

    # Save a new investigation.
    i = build_investigation(e, score, severity, evidence, actions)
    report_id = i.id
    db.add(i)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        i = db.get(Investigation, report_id)
        if i is None:
            raise
    return serialize_investigation(i, e, db)


def build_investigation(e: Event, score: int, severity: str, evidence: list, actions: list) -> Investigation:
    return Investigation(
        id="inv-" + sha256(e.id.encode()).hexdigest()[:24],
        event_id=e.id,
        risk_score=score,
        severity=severity,
        evidence=evidence,
        recommended_actions=actions,
        status="awaiting_human_review",
        created_at=datetime.now(timezone.utc),
    )



@app.get("/api/investigations")
def list_investigations(
    db: Session = Depends(get_db)
):
    investigations = db.scalars(
        select(Investigation)
        .order_by(
            Investigation.created_at.desc()
        )
        .limit(200)
    ).all()

    results = []

    for i in investigations:
        e = db.get(Event, i.event_id)

        if e:
            results.append(
                serialize_investigation(i, e, db)
            )

    return results


# ============================================================
# GET INDIVIDUAL INVESTIGATION REPORT
# ============================================================

@app.get("/api/investigations/{investigation_id}")
def get_investigation(
    investigation_id: str,
    db: Session = Depends(get_db)
):
    i = db.get(Investigation, investigation_id)

    if not i:
        raise HTTPException(
            status_code=404,
            detail="Investigation not found"
        )

    e = db.get(Event, i.event_id)

    if not e:
        raise HTTPException(
            status_code=404,
            detail="Associated event not found"
        )

    return serialize_investigation(i, e, db)


def copilot_case(investigation_id: str, db: Session):
    investigation = db.get(Investigation, investigation_id)
    event = db.get(Event, investigation.event_id) if investigation else None
    if investigation is None or event is None:
        raise HTTPException(status_code=404, detail="Investigation or associated event not found")
    return investigation, event


@app.get("/api/investigations/{investigation_id}/copilot")
def copilot_state(investigation_id: str, db: Session = Depends(get_db)):
    investigation, _ = copilot_case(investigation_id, db)
    decisions = db.scalars(
        select(ActionDecision).where(ActionDecision.investigation_id == investigation_id)
    )
    return {
        "actions": investigation.recommended_actions,
        "decisions": {row.action_index: row.decision for row in decisions},
        "provider_enabled": provider_enabled(),
        "provider": provider_name(),
    }


@app.post("/api/investigations/{investigation_id}/copilot")
def ask_copilot(investigation_id: str, payload: Question, db: Session = Depends(get_db)):
    investigation, event = copilot_case(investigation_id, db)
    query = knowledge_query(payload.question, event.type)
    if query and not blocked_request(payload.question):
        db.close()
        return ask_knowledge(payload.question, query)
    timestamp = event.occurred_at
    related = db.scalars(
        select(Event.type).where(
            Event.user == event.user, Event.id != event.id,
            Event.occurred_at >= timestamp - timedelta(minutes=30),
            Event.occurred_at <= timestamp,
        ).order_by(Event.occurred_at.desc(), Event.id).limit(10)
    ).all()
    severity = investigation.severity
    evidence = {
        "risk": f"The rule engine assigned {severity} severity at {investigation.risk_score}/100.",
        "related": (
            "Related event types from the previous 30 minutes, most recent first: "
            + ", ".join(kind.replace("_", " ") for kind in related) + "."
            if related else "No earlier events were found for this account in the previous 30 minutes."
        ),
    }
    for index, signal in enumerate(investigation.evidence[:10]):
        evidence[f"signal-{index}"] = f"{signal['signal']} added {signal['points']} rule points."

    actions = investigation.recommended_actions
    # Release the database connection before waiting for an optional model provider.
    db.close()
    reply, mode = ask(payload.question, evidence, actions)
    return {
        "answer": reply.answer,
        "evidence": [evidence[item] for item in dict.fromkeys(reply.evidence_ids)],
        "suggested_actions": [actions[index] for index in dict.fromkeys(reply.action_ids)],
        "sources": [],
        "retrieval_mode": "not_requested",
        "mode": mode,
    }


@app.post("/api/investigations/{investigation_id}/copilot/actions/{action_index}")
def decide_action(investigation_id: str, action_index: int, payload: Decision, db: Session = Depends(get_db)):
    investigation, _ = copilot_case(investigation_id, db)
    if not 0 <= action_index < len(investigation.recommended_actions):
        raise HTTPException(status_code=404, detail="Action not found")

    key = (investigation_id, action_index)
    existing = db.get(ActionDecision, key)
    if existing is None:
        db.add(ActionDecision(
            investigation_id=investigation_id, action_index=action_index,
            decision=payload.decision, decided_at=datetime.now(timezone.utc),
        ))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            existing = db.get(ActionDecision, key)
            if existing is None:
                raise
    if existing is not None and existing.decision != payload.decision:
        raise HTTPException(status_code=409, detail="An analyst decision was already recorded")
    return {"action_index": action_index, "decision": payload.decision}


# ============================================================
# UPDATE INVESTIGATION STATUS
# ============================================================

@app.patch("/api/investigations/{investigation_id}")
def update_investigation(
    investigation_id: str,
    payload: StatusInput,
    db: Session = Depends(get_db)
):
    i = db.get(Investigation, investigation_id)

    if not i:
        raise HTTPException(
            status_code=404,
            detail="Investigation not found"
        )

    i.status = payload.status

    db.commit()

    e = db.get(Event, i.event_id)

    if not e:
        raise HTTPException(
            status_code=404,
            detail="Associated event not found"
        )

    return serialize_investigation(i, e, db)


# ============================================================
# DASHBOARD STATISTICS
# ============================================================

@app.get("/api/stats")
def stats(
    db: Session = Depends(get_db)
):
    events_count = db.scalar(
        select(func.count())
        .select_from(Event)
    )

    investigations_count = db.scalar(
        select(func.count())
        .select_from(Investigation)
    )

    critical_count = db.scalar(
        select(func.count())
        .select_from(Investigation)
        .where(
            Investigation.severity == "critical"
        )
    )

    return {
        "events": events_count,
        "investigations": investigations_count,
        "critical_investigations": critical_count,
        "alerts": db.scalar(select(func.count()).select_from(EventAssessment).where(EventAssessment.alert.is_(True))) or 0,
    }


@app.get("/api/event-feed")
def event_feed(
    page: int = Query(1, ge=1),
    page_size: int = Query(10, ge=1, le=100),
    search: str = Query("", max_length=255),
    event_type: str = Query("", max_length=60),
    alerts_only: bool = False,
    db: Session = Depends(get_db),
):
    statement = select(Event, EventAssessment).outerjoin(EventAssessment, EventAssessment.event_id == Event.id)
    if search.strip():
        term = search.strip()
        statement = statement.where(or_(
            Event.id.icontains(term, autoescape=True),
            Event.user.icontains(term, autoescape=True),
            Event.ip.icontains(term, autoescape=True),
        ))
    if event_type:
        statement = statement.where(Event.type == event_type)
    if alerts_only:
        statement = statement.where(EventAssessment.alert.is_(True))
    total = db.scalar(select(func.count()).select_from(statement.subquery())) or 0
    rows = db.execute(
        statement.order_by(Event.occurred_at.desc(), Event.id.desc()).offset((page - 1) * page_size).limit(page_size)
    ).all()
    return {
        "items": [
            {
                **serialize_event(event),
                "assessment": None if assessment is None else {
                    "rule_score": assessment.rule_score,
                    "severity": assessment.severity,
                    "alert": assessment.alert,
                    "hybrid_score": assessment.analysis["hybrid_risk"]["score"],
                },
            } for event, assessment in rows
        ],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@app.get("/api/investigation-feed")
def investigation_feed(db: Session = Depends(get_db)):
    # The live overview only needs these columns, not full ML explanations.
    rows = db.execute(
        select(Investigation.id, Investigation.event_id, Investigation.severity,
               Investigation.risk_score, Investigation.status)
        .order_by(Investigation.created_at.desc(), Investigation.id.desc())
    )
    return [dict(row._mapping) for row in rows]


@app.get("/api/dashboard/analytics")
def analytics(hours: int = Query(24, ge=1, le=72), db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    end = now.replace(minute=0, second=0, microsecond=0)
    start = end - timedelta(hours=hours - 1)
    buckets = {
        start + timedelta(hours=index): {"events": 0, "alerts": 0, "risk_total": 0, "scored": 0}
        for index in range(hours)
    }
    users = defaultdict(lambda: {"events": 0, "failed_logins": 0, "alerts": 0})
    rows = db.execute(
        select(Event.occurred_at, Event.user, Event.failed_logins,
               EventAssessment.rule_score, EventAssessment.alert)
        .outerjoin(EventAssessment, EventAssessment.event_id == Event.id)
        .where(Event.occurred_at >= start, Event.occurred_at <= now)
    )
    for occurred_at, user, failures, risk_score, alert in rows:
        timestamp = occurred_at.replace(tzinfo=timezone.utc) if occurred_at.tzinfo is None else occurred_at.astimezone(timezone.utc)
        bucket = buckets[timestamp.replace(minute=0, second=0, microsecond=0)]
        bucket["events"] += 1
        bucket["alerts"] += int(bool(alert))
        users[user]["events"] += 1
        users[user]["failed_logins"] += failures
        users[user]["alerts"] += int(bool(alert))
        if risk_score is not None:
            bucket["risk_total"] += risk_score
            bucket["scored"] += 1
    top_users = sorted(users.items(), key=lambda item: (-item[1]["alerts"], -item[1]["failed_logins"], item[0]))[:10]
    return {
        "hours": hours,
        "trend": [
            {"hour": hour.isoformat(), "events": values["events"], "alerts": values["alerts"],
             "average_rule_risk": round(values["risk_total"] / values["scored"], 1) if values["scored"] else None}
            for hour, values in buckets.items()
        ],
        "users": [{"user": user, **values} for user, values in top_users],
    }


def ingest_simulated_event(event: dict):
    with SessionLocal() as db:
        ingest_event(EventInput.model_validate(event), db)


@app.get("/api/simulator")
def simulator_status():
    return simulator.state()


@app.post("/api/simulator/start")
async def start_simulator():
    return simulator.start(ingest_simulated_event)


@app.post("/api/simulator/stop")
async def stop_simulator():
    return await simulator.stop()


def live_revision():
    with SessionLocal() as db:
        counts = stats(db)
        history = investigation_feed(db)
    return {"counts": counts, "history": history, "simulator": simulator.state()}


@app.websocket("/ws/events")
async def live_events(socket: WebSocket):
    origin = socket.headers.get("origin")
    same_host = f"{'https' if socket.url.scheme == 'wss' else 'http'}://{socket.headers.get('host')}"
    if origin and origin not in {same_host, "http://localhost:5173", "http://127.0.0.1:5173"}:
        await socket.close(code=1008)
        return
    await socket.accept()
    previous = None
    try:
        while True:
            snapshot = await run_in_threadpool(live_revision)
            if snapshot != previous:
                await socket.send_json({"type": "dashboard_changed", **snapshot})
                previous = snapshot
            try:
                await asyncio.wait_for(socket.receive_text(), timeout=2)
            except TimeoutError:
                pass
    except WebSocketDisconnect:
        pass


@app.get("/api/investigations/{investigation_id}/export")
def export_investigation(investigation_id: str, db: Session = Depends(get_db)):
    investigation, event = copilot_case(investigation_id, db)
    decisions = db.scalars(
        select(ActionDecision).where(ActionDecision.investigation_id == investigation_id)
        .order_by(ActionDecision.action_index)
    ).all()
    payload = {
        "schema_version": 1,
        "event": serialize_event(event),
        "investigation": serialize_investigation(investigation, event, db),
        "analyst_decisions": [
            {"action_index": decision.action_index, "decision": decision.decision, "decided_at": decision.decided_at}
            for decision in decisions
        ],
    }
    return JSONResponse(
        content=jsonable_encoder(payload),
        headers={"Content-Disposition": f'attachment; filename="{investigation.id}.json"'},
    )


# The container serves the compiled dashboard from the API's own origin.
if os.getenv("SENTINEL_STATIC_DIR"):
    from starlette.staticfiles import StaticFiles
    app.mount("/", StaticFiles(directory=os.environ["SENTINEL_STATIC_DIR"], html=True), name="dashboard")
