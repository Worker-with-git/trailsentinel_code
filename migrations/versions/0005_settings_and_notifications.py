from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0005"
down_revision: Union[str, Sequence[str], None] = "0004"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    op.create_table(
        "notification_channels",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("channel_type", sa.Text(), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("min_priority", sa.Text(), server_default=sa.text("'high'"), nullable=False),
        sa.Column("notify_on_suppressed", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("cooldown_minutes", sa.Integer(), server_default=sa.text("5"), nullable=False),
        sa.Column("max_per_hour", sa.Integer(), server_default=sa.text("20"), nullable=False),
        sa.Column("config_json", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.Column("secret_ref", sa.Text(), nullable=True),
        sa.Column("secret_value", sa.Text(), nullable=True),
        sa.Column("secret_hint", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_by", sa.BigInteger(), nullable=True),
        sa.CheckConstraint("channel_type IN ('telegram', 'email', 'webhook')", name=op.f("ck_notification_channels_channel_type")),
        sa.CheckConstraint("min_priority IN ('high', 'medium', 'low')", name=op.f("ck_notification_channels_min_priority")),
        sa.CheckConstraint("cooldown_minutes >= 0", name=op.f("ck_notification_channels_cooldown")),
        sa.CheckConstraint("max_per_hour >= 1", name=op.f("ck_notification_channels_max_per_hour")),
        sa.ForeignKeyConstraint(["updated_by"], ["app_users.id"], name=op.f("fk_notification_channels_updated_by_app_users"), ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notification_channels")),
        sa.UniqueConstraint("name", name=op.f("uq_notification_channels_name")),
    )
    op.create_index(op.f("ix_notification_channels_enabled_channel_type"), "notification_channels", ["enabled", "channel_type"], unique=False)

    op.create_table(
        "notification_deliveries",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("channel_id", sa.BigInteger(), nullable=False),
        sa.Column("incident_id", sa.BigInteger(), nullable=True),
        sa.Column("event_type", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("event_type IN ('incident_created', 'incident_escalated', 'test')", name=op.f("ck_notification_deliveries_event_type")),
        sa.CheckConstraint("status IN ('sent', 'failed', 'skipped')", name=op.f("ck_notification_deliveries_status")),
        sa.ForeignKeyConstraint(["channel_id"], ["notification_channels.id"], name=op.f("fk_notification_deliveries_channel_id_notification_channels"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], name=op.f("fk_notification_deliveries_incident_id_incidents"), ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notification_deliveries")),
    )
    op.create_index(op.f("ix_notification_deliveries_channel_id_created_at"), "notification_deliveries", ["channel_id", "created_at"], unique=False)
    op.create_index(op.f("ix_notification_deliveries_channel_id_incident_id_event_type"), "notification_deliveries", ["channel_id", "incident_id", "event_type"], unique=False)

    op.create_table(
        "app_settings",
        sa.Column("key", sa.Text(), nullable=False),
        sa.Column("value_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_by", sa.BigInteger(), nullable=True),
        sa.ForeignKeyConstraint(["updated_by"], ["app_users.id"], name=op.f("fk_app_settings_updated_by_app_users"), ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("key", name=op.f("pk_app_settings")),
    )

def downgrade() -> None:
    op.drop_table("app_settings")
    op.drop_index(op.f("ix_notification_deliveries_channel_id_incident_id_event_type"), table_name="notification_deliveries")
    op.drop_index(op.f("ix_notification_deliveries_channel_id_created_at"), table_name="notification_deliveries")
    op.drop_table("notification_deliveries")
    op.drop_index(op.f("ix_notification_channels_enabled_channel_type"), table_name="notification_channels")
    op.drop_table("notification_channels")
