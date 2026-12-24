from alembic import context
from app.database import Base, engine


def migrate(connection):
    context.configure(connection=connection, target_metadata=Base.metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


if context.is_offline_mode():
    raise RuntimeError("This migration requires a live connection for safe legacy-data reconciliation.")
else:
    connection = context.config.attributes.get("connection")
    if connection is not None:
        migrate(connection)
    else:
        with engine.connect() as connection:
            migrate(connection)
