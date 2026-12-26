from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = '0003'
down_revision: Union[str, Sequence[str], None] = '0002'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    op.create_table('app_users',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('username', sa.Text(), nullable=False),
    sa.Column('password_hash', sa.Text(), nullable=False),
    sa.Column('role', sa.Text(), server_default=sa.text("'analyst'"), nullable=False),
    sa.Column('is_active', sa.Boolean(), server_default=sa.text('true'), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('disabled_at', sa.DateTime(timezone=True), nullable=True),
    sa.CheckConstraint("role IN ('admin', 'analyst')", name=op.f('ck_app_users_role')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_app_users')),
    sa.UniqueConstraint('username', name=op.f('uq_app_users_username'))
    )
    op.create_table('worker_state',
    sa.Column('worker_name', sa.Text(), nullable=False),
    sa.Column('ready', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('bundle_sha256', sa.Text(), nullable=True),
    sa.Column('slice_name', sa.Text(), nullable=True),
    sa.Column('slice_sha256', sa.Text(), nullable=True),
    sa.Column('ip_ranges_sha256', sa.Text(), nullable=True),
    sa.Column('models_json', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    sa.Column('validation_error', sa.Text(), nullable=True),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_heartbeat', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_run_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('checkpoint_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('checkpoint_session_id', sa.Text(), nullable=True),
    sa.Column('scored_sessions', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('incidents_created', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('incidents_suppressed', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.PrimaryKeyConstraint('worker_name', name=op.f('pk_worker_state'))
    )
    op.create_table('auth_sessions',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('user_id', sa.BigInteger(), nullable=False),
    sa.Column('token_hash', sa.Text(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_seen_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['app_users.id'], name=op.f('fk_auth_sessions_user_id_app_users'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_auth_sessions')),
    sa.UniqueConstraint('token_hash', name=op.f('uq_auth_sessions_token_hash'))
    )
    op.create_index(op.f('ix_auth_sessions_expires_at'), 'auth_sessions', ['expires_at'], unique=False)
    op.create_index(op.f('ix_auth_sessions_user_id'), 'auth_sessions', ['user_id'], unique=False)
    op.create_table('replay_runs',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('name', sa.Text(), nullable=True),
    sa.Column('source_batch', sa.Text(), nullable=False),
    sa.Column('include_background', sa.Boolean(), server_default=sa.text('true'), nullable=False),
    sa.Column('background_limit', sa.Integer(), server_default=sa.text('20'), nullable=False),
    sa.Column('speed', sa.Float(), server_default=sa.text('1.0'), nullable=False),
    sa.Column('status', sa.Text(), server_default=sa.text("'pending'"), nullable=False),
    sa.Column('total_sessions', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('processed_sessions', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('pending_steps', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('bundle_sha256', sa.Text(), nullable=True),
    sa.Column('error', sa.Text(), nullable=True),
    sa.Column('created_by', sa.BigInteger(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("status IN ('pending', 'running', 'paused', 'completed', 'stopped')", name=op.f('ck_replay_runs_status')),
    sa.CheckConstraint('speed > 0', name=op.f('ck_replay_runs_speed')),
    sa.ForeignKeyConstraint(['created_by'], ['app_users.id'], name=op.f('fk_replay_runs_created_by_app_users'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_replay_runs'))
    )
    op.create_index(op.f('ix_replay_runs_status_updated_at'), 'replay_runs', ['status', 'updated_at'], unique=False)
    op.create_table('session_scores',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('session_id', sa.Text(), nullable=False),
    sa.Column('bundle_sha256', sa.Text(), nullable=False),
    sa.Column('dataset', sa.Text(), nullable=False),
    sa.Column('event_count', sa.Integer(), nullable=False),
    sa.Column('filtered_event_count', sa.Integer(), nullable=False),
    sa.Column('skipped_empty', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('events_fingerprint', sa.Text(), nullable=False),
    sa.Column('scored_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('lstm_mean', sa.Float(), nullable=True),
    sa.Column('lstm_max', sa.Float(), nullable=True),
    sa.Column('lstm_thr_01', sa.Float(), nullable=True),
    sa.Column('lstm_thr_005', sa.Float(), nullable=True),
    sa.Column('lstm_alert_01', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('lstm_alert_005', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('markov_mean', sa.Float(), nullable=True),
    sa.Column('markov_max', sa.Float(), nullable=True),
    sa.Column('markov_thr_01', sa.Float(), nullable=True),
    sa.Column('markov_thr_005', sa.Float(), nullable=True),
    sa.Column('markov_alert_01', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('markov_alert_005', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('r1_count', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('r2_count', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('r3_count', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('r1_alert', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('r2_alert', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('r3_alert', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('priority', sa.Text(), nullable=True),
    sa.Column('priority_reason', sa.Text(), nullable=True),
    sa.Column('threshold_tier', sa.Text(), nullable=False),
    sa.Column('signature_hash', sa.Text(), nullable=True),
    sa.Column('signature_summary', sa.Text(), nullable=True),
    sa.Column('windows_json', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    sa.Column('rules_detail_json', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    sa.CheckConstraint("priority IS NULL OR priority IN ('high', 'medium', 'low')", name=op.f('ck_session_scores_priority')),
    sa.CheckConstraint("threshold_tier IN ('strict_005', 'sensitive_01', 'rules_only', 'normal')", name=op.f('ck_session_scores_threshold_tier')),
    sa.ForeignKeyConstraint(['session_id'], ['sessions.session_id'], name=op.f('fk_session_scores_session_id_sessions'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_session_scores')),
    sa.UniqueConstraint('session_id', 'bundle_sha256', name=op.f('uq_session_scores_session_id_bundle_sha256'))
    )
    op.create_index(op.f('ix_session_scores_dataset_priority'), 'session_scores', ['dataset', 'priority'], unique=False)
    op.create_index(op.f('ix_session_scores_dataset_scored_at'), 'session_scores', ['dataset', 'scored_at'], unique=False)
    op.create_index(op.f('ix_session_scores_dataset_threshold_tier'), 'session_scores', ['dataset', 'threshold_tier'], unique=False)
    op.create_table('suppression_rules',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('actor_pattern', sa.Text(), nullable=False),
    sa.Column('token_signature', sa.Text(), nullable=False),
    sa.Column('reason', sa.Text(), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('is_active', sa.Boolean(), server_default=sa.text('true'), nullable=False),
    sa.Column('created_by', sa.BigInteger(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('deactivated_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('deactivated_by', sa.BigInteger(), nullable=True),
    sa.Column('hit_count', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('last_hit_at', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['created_by'], ['app_users.id'], name=op.f('fk_suppression_rules_created_by_app_users'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['deactivated_by'], ['app_users.id'], name=op.f('fk_suppression_rules_deactivated_by_app_users'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_suppression_rules'))
    )
    op.create_index(op.f('ix_suppression_rules_actor_pattern'), 'suppression_rules', ['actor_pattern'], unique=False)
    op.create_index(op.f('ix_suppression_rules_is_active_expires_at'), 'suppression_rules', ['is_active', 'expires_at'], unique=False)
    op.create_table('incidents',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('session_id', sa.Text(), nullable=False),
    sa.Column('bundle_sha256', sa.Text(), nullable=False),
    sa.Column('dataset', sa.Text(), nullable=False),
    sa.Column('actor_key', sa.Text(), nullable=False),
    sa.Column('session_started_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('priority', sa.Text(), nullable=False),
    sa.Column('priority_reason', sa.Text(), nullable=True),
    sa.Column('threshold_tier', sa.Text(), nullable=False),
    sa.Column('signature_hash', sa.Text(), nullable=False),
    sa.Column('signature_summary', sa.Text(), nullable=True),
    sa.Column('status', sa.Text(), server_default=sa.text("'open'"), nullable=False),
    sa.Column('suppressed_by_rule_id', sa.BigInteger(), nullable=True),
    sa.Column('analyst_note', sa.Text(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('resolved_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('resolved_by', sa.BigInteger(), nullable=True),
    sa.CheckConstraint("priority IN ('high', 'medium', 'low')", name=op.f('ck_incidents_priority')),
    sa.CheckConstraint("status IN ('open', 'acknowledged', 'resolved', 'false_positive', 'suppressed')", name=op.f('ck_incidents_status')),
    sa.CheckConstraint("threshold_tier IN ('strict_005', 'sensitive_01', 'rules_only')", name=op.f('ck_incidents_threshold_tier')),
    sa.ForeignKeyConstraint(['resolved_by'], ['app_users.id'], name=op.f('fk_incidents_resolved_by_app_users'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['session_id'], ['sessions.session_id'], name=op.f('fk_incidents_session_id_sessions'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['suppressed_by_rule_id'], ['suppression_rules.id'], name=op.f('fk_incidents_suppressed_by_rule_id_suppression_rules'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_incidents')),
    sa.UniqueConstraint('session_id', 'bundle_sha256', name=op.f('uq_incidents_session_id_bundle_sha256'))
    )
    op.create_index(op.f('ix_incidents_dataset_status_priority'), 'incidents', ['dataset', 'status', 'priority'], unique=False)
    op.create_index(op.f('ix_incidents_session_started_at'), 'incidents', ['session_started_at'], unique=False)
    op.create_index(op.f('ix_incidents_signature_hash_session_started_at'), 'incidents', ['signature_hash', 'session_started_at'], unique=False)
    op.create_table('replay_items',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('run_id', sa.BigInteger(), nullable=False),
    sa.Column('seq_no', sa.Integer(), nullable=False),
    sa.Column('session_id', sa.Text(), nullable=False),
    sa.Column('dataset', sa.Text(), nullable=False),
    sa.Column('is_attack', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('scenario_name', sa.Text(), nullable=True),
    sa.Column('status', sa.Text(), server_default=sa.text("'pending'"), nullable=False),
    sa.Column('replayed_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('priority', sa.Text(), nullable=True),
    sa.Column('threshold_tier', sa.Text(), nullable=True),
    sa.Column('score_json', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    sa.CheckConstraint("priority IS NULL OR priority IN ('high', 'medium', 'low')", name=op.f('ck_replay_items_priority')),
    sa.CheckConstraint("status IN ('pending', 'scored', 'skipped')", name=op.f('ck_replay_items_status')),
    sa.CheckConstraint("threshold_tier IS NULL OR threshold_tier IN ('strict_005', 'sensitive_01', 'rules_only', 'normal')", name=op.f('ck_replay_items_threshold_tier')),
    sa.ForeignKeyConstraint(['run_id'], ['replay_runs.id'], name=op.f('fk_replay_items_run_id_replay_runs'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['session_id'], ['sessions.session_id'], name=op.f('fk_replay_items_session_id_sessions'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_replay_items')),
    sa.UniqueConstraint('run_id', 'seq_no', name=op.f('uq_replay_items_run_id_seq_no')),
    sa.UniqueConstraint('run_id', 'session_id', name=op.f('uq_replay_items_run_id_session_id'))
    )
    op.create_index(op.f('ix_replay_items_run_id_status_seq_no'), 'replay_items', ['run_id', 'status', 'seq_no'], unique=False)
    op.create_table('llm_analyses',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('incident_id', sa.BigInteger(), nullable=False),
    sa.Column('score_fingerprint', sa.Text(), nullable=False),
    sa.Column('profile', sa.Text(), nullable=False),
    sa.Column('provider_model', sa.Text(), nullable=False),
    sa.Column('prompt_summary_json', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('triage_label', sa.Text(), nullable=False),
    sa.Column('response_text', sa.Text(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('created_by', sa.BigInteger(), nullable=True),
    sa.CheckConstraint("profile IN ('cloud-redacted', 'local-detailed')", name=op.f('ck_llm_analyses_profile')),
    sa.CheckConstraint("triage_label IN ('likely_benign', 'needs_review', 'likely_malicious')", name=op.f('ck_llm_analyses_triage_label')),
    sa.ForeignKeyConstraint(['created_by'], ['app_users.id'], name=op.f('fk_llm_analyses_created_by_app_users'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['incident_id'], ['incidents.id'], name=op.f('fk_llm_analyses_incident_id_incidents'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_llm_analyses')),
    sa.UniqueConstraint('incident_id', 'score_fingerprint', 'profile', 'provider_model', name='uq_llm_analyses_cache_key')
    )
    op.create_index(op.f('ix_llm_analyses_incident_id_created_at'), 'llm_analyses', ['incident_id', 'created_at'], unique=False)
    op.create_index(op.f('ix_events_dataset_event_time'), 'events', ['dataset', 'event_time'], unique=False)
    op.create_index(op.f('ix_sessions_dataset_ended_at'), 'sessions', ['dataset', 'ended_at'], unique=False)

def downgrade() -> None:
    op.drop_index(op.f('ix_sessions_dataset_ended_at'), table_name='sessions')
    op.drop_index(op.f('ix_events_dataset_event_time'), table_name='events')
    op.drop_index(op.f('ix_llm_analyses_incident_id_created_at'), table_name='llm_analyses')
    op.drop_table('llm_analyses')
    op.drop_index(op.f('ix_replay_items_run_id_status_seq_no'), table_name='replay_items')
    op.drop_table('replay_items')
    op.drop_index(op.f('ix_incidents_signature_hash_session_started_at'), table_name='incidents')
    op.drop_index(op.f('ix_incidents_session_started_at'), table_name='incidents')
    op.drop_index(op.f('ix_incidents_dataset_status_priority'), table_name='incidents')
    op.drop_table('incidents')
    op.drop_index(op.f('ix_suppression_rules_is_active_expires_at'), table_name='suppression_rules')
    op.drop_index(op.f('ix_suppression_rules_actor_pattern'), table_name='suppression_rules')
    op.drop_table('suppression_rules')
    op.drop_index(op.f('ix_session_scores_dataset_threshold_tier'), table_name='session_scores')
    op.drop_index(op.f('ix_session_scores_dataset_scored_at'), table_name='session_scores')
    op.drop_index(op.f('ix_session_scores_dataset_priority'), table_name='session_scores')
    op.drop_table('session_scores')
    op.drop_index(op.f('ix_replay_runs_status_updated_at'), table_name='replay_runs')
    op.drop_table('replay_runs')
    op.drop_index(op.f('ix_auth_sessions_user_id'), table_name='auth_sessions')
    op.drop_index(op.f('ix_auth_sessions_expires_at'), table_name='auth_sessions')
    op.drop_table('auth_sessions')
    op.drop_table('worker_state')
    op.drop_table('app_users')
