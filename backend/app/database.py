"""Database configuration, ORM models and session dependency."""

import os
from datetime import datetime
from sqlalchemy import create_engine, String, Integer, DateTime, Boolean, ForeignKey, JSON, Index, event, URL
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session

DATABASE_URL = os.getenv("DATABASE_URL")
if DATABASE_URL is None and os.getenv("SENTINEL_DB_HOST"):
    DATABASE_URL = URL.create("postgresql+psycopg", username="sentinel",
        password=os.environ["POSTGRES_PASSWORD"], host=os.environ["SENTINEL_DB_HOST"], database="sentinelai")
DATABASE_URL = DATABASE_URL or "sqlite:///./sentinelai.db"
IS_SQLITE = isinstance(DATABASE_URL, str) and DATABASE_URL.startswith("sqlite")

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True,
    connect_args={"check_same_thread": False}
    if IS_SQLITE
    else {},
)

if IS_SQLITE:
    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")

SessionLocal = sessionmaker(bind=engine)


class Base(DeclarativeBase):
    pass


# ============================================================
# DATABASE MODELS
# ============================================================

class Event(Base):
    __tablename__ = "events"

    id: Mapped[str] = mapped_column(
        String(64), primary_key=True
    )

    user: Mapped[str] = mapped_column(
        String(255), index=True
    )

    type: Mapped[str] = mapped_column(
        String(60), index=True
    )

    ip: Mapped[str] = mapped_column(String(45))

    country: Mapped[str] = mapped_column(String(2))

    failed_logins: Mapped[int] = mapped_column(
        Integer, default=0
    )

    privileged_token: Mapped[bool] = mapped_column(
        Boolean, default=False
    )

    description: Mapped[str] = mapped_column(
        String(1000), default=""
    )

    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True
    )


class Investigation(Base):
    __tablename__ = "investigations"
    __table_args__ = (Index("uq_investigations_event", "event_id", unique=True),)

    id: Mapped[str] = mapped_column(
        String(64), primary_key=True
    )

    event_id: Mapped[str] = mapped_column(
        ForeignKey("events.id"), index=True
    )

    risk_score: Mapped[int] = mapped_column(Integer)

    severity: Mapped[str] = mapped_column(String(20))

    status: Mapped[str] = mapped_column(
        String(40),
        default="awaiting_human_review"
    )

    evidence: Mapped[list] = mapped_column(JSON)

    recommended_actions: Mapped[list] = mapped_column(JSON)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True)
    )


class ActionDecision(Base):
    __tablename__ = "investigation_action_decisions"

    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id"), primary_key=True)
    action_index: Mapped[int] = mapped_column(Integer, primary_key=True)
    decision: Mapped[str] = mapped_column(String(10))
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class EventAssessment(Base):
    __tablename__ = "event_assessments"

    event_id: Mapped[str] = mapped_column(ForeignKey("events.id"), primary_key=True)
    rule_score: Mapped[int] = mapped_column(Integer)
    severity: Mapped[str] = mapped_column(String(20))
    alert: Mapped[bool] = mapped_column(Boolean, index=True)
    analysis: Mapped[dict] = mapped_column(JSON)
    evidence: Mapped[list] = mapped_column(JSON)
    recommended_actions: Mapped[list] = mapped_column(JSON)


def get_db():
    with SessionLocal() as db:
        yield db


class IntegrityArchive(Base):
    __tablename__ = "integrity_archive"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    reason: Mapped[str] = mapped_column(String(60))
    source_table: Mapped[str] = mapped_column(String(60))
    payload: Mapped[dict] = mapped_column(JSON)
