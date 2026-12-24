"""Archive duplicate and orphan records and constrain investigation identity."""
import json
from alembic import op
import sqlalchemy as sa

revision = "0002_integrity"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None


def upgrade():
    connection = op.get_bind()
    metadata = sa.MetaData()
    metadata.reflect(bind=connection, only=["events", "investigations", "investigation_action_decisions", "event_assessments"])
    events, cases, decisions, assessments = (metadata.tables[name] for name in (
        "events", "investigations", "investigation_action_decisions", "event_assessments"))
    if sa.inspect(connection).has_table("integrity_archive"):
        archive = sa.Table("integrity_archive", metadata, autoload_with=connection)
    else:
        archive = op.create_table("integrity_archive",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("reason", sa.String(60), nullable=False),
            sa.Column("source_table", sa.String(60), nullable=False),
            sa.Column("payload", sa.JSON(), nullable=False))

    def save(row, table, reason):
        connection.execute(archive.insert().values(reason=reason, source_table=table.name,
            payload=json.loads(json.dumps(dict(row), default=str))))

    for table, key, parent, parent_key in ((decisions, decisions.c.investigation_id, cases, cases.c.id),
            (assessments, assessments.c.event_id, events, events.c.id)):
        condition = ~key.in_(sa.select(parent_key))
        for row in connection.execute(sa.select(table).where(condition)).mappings():
            save(row, table, "orphan")
        connection.execute(table.delete().where(condition))

    for case in connection.execute(sa.select(cases).order_by(cases.c.created_at.desc(), cases.c.id.desc())).mappings().all():
        if connection.scalar(sa.select(events.c.id).where(events.c.id == case["event_id"])) is None:
            reason, canonical = "orphan", None
        else:
            canonical = connection.execute(sa.select(cases).where(cases.c.event_id == case["event_id"])
                .order_by(cases.c.created_at.desc(), cases.c.id.desc()).limit(1)).mappings().one()
            if canonical["id"] == case["id"]:
                continue
            reason = "duplicate"
        for decision in connection.execute(sa.select(decisions).where(decisions.c.investigation_id == case["id"])).mappings().all():
            save(decision, decisions, reason)
            index = decision["action_index"]
            if canonical is not None and 0 <= index < len(case["recommended_actions"]):
                action = case["recommended_actions"][index]
                if action in canonical["recommended_actions"]:
                    target = canonical["recommended_actions"].index(action)
                    condition = sa.and_(decisions.c.investigation_id == canonical["id"], decisions.c.action_index == target)
                    existing = connection.execute(sa.select(decisions).where(condition)).mappings().one_or_none()
                    if existing is None:
                        connection.execute(decisions.insert().values(investigation_id=canonical["id"], action_index=target,
                            decision=decision["decision"], decided_at=decision["decided_at"]))
                    elif decision["decided_at"] > existing["decided_at"]:
                        save(existing, decisions, "superseded_decision")
                        connection.execute(decisions.update().where(condition).values(decision=decision["decision"], decided_at=decision["decided_at"]))
        connection.execute(decisions.delete().where(decisions.c.investigation_id == case["id"]))
        save(case, cases, reason)
        connection.execute(cases.delete().where(cases.c.id == case["id"]))
    if "uq_investigations_event" not in {index["name"] for index in sa.inspect(connection).get_indexes("investigations")}:
        op.create_index("uq_investigations_event", "investigations", ["event_id"], unique=True)


def downgrade():
    raise RuntimeError("Restore a pre-upgrade backup to reverse integrity reconciliation.")
