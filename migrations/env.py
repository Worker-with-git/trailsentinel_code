from __future__ import annotations

from logging.config import fileConfig

from alembic import context
from sqlalchemy import pool

from trailsentinel.store import db, schema

config = context.config

if config.config_file_name is not None and config.attributes.get("configure_logger", True):
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = schema.metadata

def database_name() -> str | None:
    x = context.get_x_argument(as_dictionary=True)
    return config.attributes.get("database") or x.get("db")

def run_migrations_offline() -> None:
    context.configure(
        dialect_name="postgresql",
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()

def run_with(connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()

def run_migrations_online() -> None:
    connection = config.attributes.get("connection")
    if connection is not None:
        run_with(connection)
        return
    engine = db.make_engine(db.database_url(database=database_name()), poolclass=pool.NullPool)
    try:
        with engine.connect() as conn:
            run_with(conn)
    finally:
        engine.dispose()

if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
