"""Assessment and report services shared by ingestion and investigations."""

from datetime import timezone
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from .database import Event, Investigation, EventAssessment
from .anomaly_model import HISTORY_WINDOW, analyze_anomaly
from .auth_model import AUTH_TYPES, analyze_authentication
from .classifier import classify
from .hybrid import assess

def serialize_event(e: Event):
    return {
        k: getattr(e, k)
        for k in (
            "id",
            "user",
            "type",
            "ip",
            "country",
            "failed_logins",
            "privileged_token",
            "description",
            "occurred_at",
        )
    }


def serialize_investigation(
    i: Investigation,
    e: Event,
    db: Session,
):
    assessment = db.get(EventAssessment, e.id)
    analysis = assessment.analysis if assessment is not None else compute_analysis(e, i.risk_score, db)
    return {
        "id": i.id,
        "event_id": i.event_id,
        "user": e.user,
        "risk_score": i.risk_score,
        "severity": i.severity,
        "evidence": i.evidence,
        "recommended_actions": i.recommended_actions,
        "status": i.status,
        "auto_actions_executed": False,
        "summary": (
            f"{i.severity.upper()} risk for {e.user}: "
            f"{len(i.evidence)} corroborating signal(s)."
        ),
        "scoring_method": (
            "Deterministic prototype rules, "
            "not a calibrated probability."
        ),
        **analysis,
        "created_at": i.created_at,
    }


def compute_analysis(e: Event, score: int, db: Session) -> dict:
    failure_count = recent_failure_count(e, db) if e.type in AUTH_TYPES else 0
    anomaly = analyze_anomaly(e.type, e.failed_logins, failure_count)
    classification = classify(e.type, e.failed_logins, failure_count)
    return {
        "authentication_analysis": analyze_authentication(e.type, e.failed_logins),
        "anomaly_analysis": anomaly,
        "threat_classification": classification,
        "hybrid_risk": assess(score, anomaly, classification),
    }


# ============================================================
# RULE-BASED THREAT DETECTION ENGINE
# ============================================================

def recent_failure_count(e: Event, db: Session) -> int:
    timestamp = e.occurred_at
    if timestamp.tzinfo is not None:
        timestamp = timestamp.astimezone(timezone.utc)
    return db.scalar(
        select(func.count())
        .select_from(Event)
        .where(
            Event.user == e.user,
            Event.type == "failed_login",
            Event.occurred_at >= timestamp - HISTORY_WINDOW,
            Event.occurred_at <= timestamp,
        )
    ) or 0


def detect(e: Event, db: Session):

    score = 0
    evidence = []

    def add(signal, points, detail):
        nonlocal score

        score += points

        evidence.append({
            "signal": signal,
            "points": points,
            "detail": detail,
        })

    # --------------------------------------------------------
    # Impossible travel
    # --------------------------------------------------------

    if e.type == "impossible_travel":
        add(
            "Impossible travel",
            45,
            "Reported geo-velocity anomaly "
            "(requires upstream verification)"
        )

    # --------------------------------------------------------
    # Failed authentication attempts
    # --------------------------------------------------------

    if e.failed_logins >= 20:
        add(
            "Authentication failures",
            25,
            f"{e.failed_logins} failed attempts"
        )

    elif e.failed_logins >= 5:
        add(
            "Authentication failures",
            10,
            f"{e.failed_logins} failed attempts"
        )

    # --------------------------------------------------------
    # Privileged token
    # --------------------------------------------------------

    if e.privileged_token:
        add(
            "Privileged token",
            24,
            "New privileged token detected"
        )

    # --------------------------------------------------------
    # Brute-force pattern
    # --------------------------------------------------------

    if e.type == "brute_force":
        add(
            "Brute force pattern",
            30,
            "Source classified as brute-force activity"
        )

    # --------------------------------------------------------
    # Privilege escalation
    # --------------------------------------------------------

    if e.type == "privilege_escalation":
        add(
            "Privilege escalation",
            40,
            "Source classified as privilege escalation"
        )

    # --------------------------------------------------------
    # Repeated failed logins in a 15-minute window
    # --------------------------------------------------------

    count = recent_failure_count(e, db)

    if count >= 5:
        add(
            "Repeated failures in 15 minutes",
            20,
            f"{count} stored failed-login events"
        )

    # --------------------------------------------------------
    # Risk score
    # --------------------------------------------------------

    score = min(score, 100)

    if score >= 85:
        severity = "critical"

    elif score >= 60:
        severity = "high"

    elif score >= 30:
        severity = "medium"

    else:
        severity = "low"

    # --------------------------------------------------------
    # Recommended actions
    # --------------------------------------------------------

    if score < 60:
        actions = [
            "Review activity and verify identity"
        ]

    else:
        actions = [
            "Request analyst review",
            "Consider token revocation",
            "Consider credential reset",
        ]

    return score, severity, evidence, actions
