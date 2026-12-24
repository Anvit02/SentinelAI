"""Establish the v0.8 schema, including legacy unversioned installations."""
from alembic import op
import sqlalchemy as sa

revision = "0001_baseline"
down_revision = None
branch_labels = None
depends_on = None


def table(name, *columns, indexes=()):
    inspector = sa.inspect(op.get_bind())
    if name in inspector.get_table_names():
        actual = {column["name"] for column in inspector.get_columns(name)}
        expected = {column.name for column in columns}
        if not expected <= actual:
            raise RuntimeError(f"Existing {name} schema lacks required columns: {sorted(expected - actual)}")
        primary_key = {column.name for column in columns if column.primary_key}
        if set(inspector.get_pk_constraint(name)["constrained_columns"]) != primary_key:
            raise RuntimeError(f"Existing {name} schema has an unexpected primary key.")
    else:
        op.create_table(name, *columns)
    existing_indexes = {index["name"] for index in sa.inspect(op.get_bind()).get_indexes(name)}
    for column in indexes:
        index_name = f"ix_{name}_{column}"
        if index_name not in existing_indexes:
            op.create_index(index_name, name, [column])


def upgrade():
    table("events",
          sa.Column("id", sa.String(64), primary_key=True),
          sa.Column("user", sa.String(255), nullable=False),
          sa.Column("type", sa.String(60), nullable=False),
          sa.Column("ip", sa.String(45), nullable=False),
          sa.Column("country", sa.String(2), nullable=False),
          sa.Column("failed_logins", sa.Integer(), nullable=False),
          sa.Column("privileged_token", sa.Boolean(), nullable=False),
          sa.Column("description", sa.String(1000), nullable=False),
          sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
          indexes=("user", "type", "occurred_at"))
    table("investigations",
          sa.Column("id", sa.String(64), primary_key=True),
          sa.Column("event_id", sa.String(64), sa.ForeignKey("events.id"), nullable=False),
          sa.Column("risk_score", sa.Integer(), nullable=False),
          sa.Column("severity", sa.String(20), nullable=False),
          sa.Column("status", sa.String(40), nullable=False),
          sa.Column("evidence", sa.JSON(), nullable=False),
          sa.Column("recommended_actions", sa.JSON(), nullable=False),
          sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
          indexes=("event_id",))
    table("investigation_action_decisions",
          sa.Column("investigation_id", sa.String(64), sa.ForeignKey("investigations.id"), primary_key=True),
          sa.Column("action_index", sa.Integer(), primary_key=True),
          sa.Column("decision", sa.String(10), nullable=False),
          sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False))
    table("event_assessments",
          sa.Column("event_id", sa.String(64), sa.ForeignKey("events.id"), primary_key=True),
          sa.Column("rule_score", sa.Integer(), nullable=False),
          sa.Column("severity", sa.String(20), nullable=False),
          sa.Column("alert", sa.Boolean(), nullable=False),
          sa.Column("analysis", sa.JSON(), nullable=False),
          sa.Column("evidence", sa.JSON(), nullable=False),
          sa.Column("recommended_actions", sa.JSON(), nullable=False),
          indexes=("alert",))


def downgrade():
    raise RuntimeError("Restoring a database backup is required to reverse the baseline migration.")
