from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = '0004'
down_revision: Union[str, Sequence[str], None] = '0003'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    op.create_table(
        'actor_profiles',
        sa.Column('principal_key', sa.Text(), nullable=False),
        sa.Column('display_name', sa.Text(), nullable=True),
        sa.Column('entity_type', sa.Text(), server_default=sa.text("'unknown'"), nullable=False),
        sa.Column('criticality', sa.Text(), server_default=sa.text("'normal'"), nullable=False),
        sa.Column('owner_team', sa.Text(), nullable=True),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('tags_json', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
        sa.Column('sensitivity_mode', sa.Text(), server_default=sa.text("'inherit'"), nullable=False),
        sa.Column('lstm_thr_override', sa.Float(), nullable=True),
        sa.Column('markov_thr_override', sa.Float(), nullable=True),
        sa.Column('tuning_reason', sa.Text(), nullable=True),
        sa.Column('maintenance_until', sa.DateTime(timezone=True), nullable=True),
        sa.Column('maintenance_reason', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_by', sa.BigInteger(), nullable=True),
        sa.CheckConstraint("entity_type IN ('human', 'service', 'automation', 'admin', 'unknown')", name=op.f('ck_actor_profiles_entity_type')),
        sa.CheckConstraint("criticality IN ('critical', 'high', 'normal', 'low')", name=op.f('ck_actor_profiles_criticality')),
        sa.CheckConstraint("sensitivity_mode IN ('inherit', 'strict_005', 'sensitive_01', 'custom')", name=op.f('ck_actor_profiles_sensitivity_mode')),
        sa.CheckConstraint('lstm_thr_override IS NULL OR lstm_thr_override > 0', name=op.f('ck_actor_profiles_lstm_thr')),
        sa.CheckConstraint('markov_thr_override IS NULL OR markov_thr_override > 0', name=op.f('ck_actor_profiles_markov_thr')),
        sa.ForeignKeyConstraint(['updated_by'], ['app_users.id'], name=op.f('fk_actor_profiles_updated_by_app_users'), ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('principal_key', name=op.f('pk_actor_profiles')),
    )
    op.create_index(op.f('ix_actor_profiles_criticality'), 'actor_profiles', ['criticality'], unique=False)
    op.create_index(op.f('ix_actor_profiles_sensitivity_mode'), 'actor_profiles', ['sensitivity_mode'], unique=False)

    op.create_table(
        'llm_reports',
        sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column('report_type', sa.Text(), nullable=False),
        sa.Column('target_key', sa.Text(), nullable=False),
        sa.Column('data_fingerprint', sa.Text(), nullable=False),
        sa.Column('profile', sa.Text(), nullable=False),
        sa.Column('provider_model', sa.Text(), nullable=False),
        sa.Column('prompt_summary_json', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column('response_text', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('created_by', sa.BigInteger(), nullable=True),
        sa.CheckConstraint("report_type IN ('actor_summary', 'period_summary')", name=op.f('ck_llm_reports_report_type')),
        sa.CheckConstraint("profile IN ('cloud-redacted', 'local-detailed')", name=op.f('ck_llm_reports_profile')),
        sa.ForeignKeyConstraint(['created_by'], ['app_users.id'], name=op.f('fk_llm_reports_created_by_app_users'), ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_llm_reports')),
        sa.UniqueConstraint('report_type', 'target_key', 'data_fingerprint', 'profile', 'provider_model', name='uq_llm_reports_cache_key'),
    )
    op.create_index(op.f('ix_llm_reports_report_type_target_key_created_at'), 'llm_reports', ['report_type', 'target_key', 'created_at'], unique=False)

def downgrade() -> None:
    op.drop_index(op.f('ix_llm_reports_report_type_target_key_created_at'), table_name='llm_reports')
    op.drop_table('llm_reports')
    op.drop_index(op.f('ix_actor_profiles_sensitivity_mode'), table_name='actor_profiles')
    op.drop_index(op.f('ix_actor_profiles_criticality'), table_name='actor_profiles')
    op.drop_table('actor_profiles')
