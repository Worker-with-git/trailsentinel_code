from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = '0001'
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    op.create_table('human_tasks',
    sa.Column('task_id', sa.Text(), nullable=False),
    sa.Column('card_id', sa.Text(), nullable=True),
    sa.Column('planned', sa.Boolean(), nullable=False),
    sa.Column('week', sa.Text(), nullable=True),
    sa.Column('scheduled_start', sa.DateTime(timezone=True), nullable=True),
    sa.Column('minutes', sa.Integer(), nullable=True),
    sa.Column('rare', sa.Boolean(), nullable=True),
    sa.Column('card_sent_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('done_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('window_start', sa.DateTime(timezone=True), nullable=True),
    sa.Column('window_end', sa.DateTime(timezone=True), nullable=True),
    sa.Column('window_complete', sa.Boolean(), nullable=True),
    sa.Column('outcome', sa.Text(), nullable=True),
    sa.PrimaryKeyConstraint('task_id', name=op.f('pk_human_tasks'))
    )
    op.create_table('ingest_files',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('source', sa.Text(), nullable=False),
    sa.Column('path', sa.Text(), nullable=False),
    sa.Column('size', sa.BigInteger(), nullable=False),
    sa.Column('sha256', sa.Text(), nullable=False),
    sa.Column('last_modified', sa.DateTime(timezone=True), nullable=True),
    sa.Column('records', sa.Integer(), nullable=True),
    sa.Column('event_time_min', sa.DateTime(timezone=True), nullable=True),
    sa.Column('event_time_max', sa.DateTime(timezone=True), nullable=True),
    sa.Column('status', sa.Text(), nullable=False),
    sa.Column('error', sa.Text(), nullable=True),
    sa.Column('imported_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_ingest_files')),
    sa.UniqueConstraint('path', name=op.f('uq_ingest_files_path'))
    )
    op.create_table('meta',
    sa.Column('key', sa.Text(), nullable=False),
    sa.Column('value', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.PrimaryKeyConstraint('key', name=op.f('pk_meta'))
    )
    op.create_table('sessions',
    sa.Column('session_id', sa.Text(), nullable=False),
    sa.Column('dataset', sa.Text(), nullable=False),
    sa.Column('actor_key', sa.Text(), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('ended_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('events', sa.Integer(), nullable=False),
    sa.Column('first_event_id', sa.Text(), nullable=False),
    sa.Column('end_reason', sa.Text(), nullable=True),
    sa.Column('run_session_id', sa.Text(), nullable=True),
    sa.Column('human_task_id', sa.Text(), nullable=True),
    sa.Column('algorithm_version', sa.Integer(), nullable=False),
    sa.PrimaryKeyConstraint('session_id', name=op.f('pk_sessions'))
    )
    op.create_index(op.f('ix_sessions_dataset_started_at'), 'sessions', ['dataset', 'started_at'], unique=False)
    op.create_table('eh_exports',
    sa.Column('region', sa.Text(), nullable=False),
    sa.Column('run_id', sa.Text(), nullable=False),
    sa.Column('window_start', sa.DateTime(timezone=True), nullable=False),
    sa.Column('window_end', sa.DateTime(timezone=True), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('events', sa.Integer(), nullable=True),
    sa.Column('requests', sa.Integer(), nullable=True),
    sa.Column('trigger', sa.Text(), nullable=True),
    sa.Column('tool', sa.Text(), nullable=True),
    sa.Column('caller_arn', sa.Text(), nullable=True),
    sa.Column('content_sha256', sa.Text(), nullable=True),
    sa.Column('manifest', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('file_id', sa.BigInteger(), nullable=True),
    sa.ForeignKeyConstraint(['file_id'], ['ingest_files.id'], name=op.f('fk_eh_exports_file_id_ingest_files'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('region', 'run_id', name=op.f('pk_eh_exports'))
    )
    op.create_table('events',
    sa.Column('dataset', sa.Text(), nullable=False),
    sa.Column('event_id', sa.Text(), nullable=False),
    sa.Column('event_time', sa.DateTime(timezone=True), nullable=False),
    sa.Column('event_source', sa.Text(), nullable=False),
    sa.Column('event_name', sa.Text(), nullable=False),
    sa.Column('event_name_base', sa.Text(), nullable=False),
    sa.Column('aws_region', sa.Text(), nullable=True),
    sa.Column('event_category', sa.Text(), nullable=True),
    sa.Column('event_type', sa.Text(), nullable=True),
    sa.Column('read_only', sa.Boolean(), nullable=True),
    sa.Column('management_event', sa.Boolean(), nullable=True),
    sa.Column('identity_type', sa.Text(), nullable=True),
    sa.Column('identity_arn', sa.Text(), nullable=True),
    sa.Column('principal_id', sa.Text(), nullable=True),
    sa.Column('account_id', sa.Text(), nullable=True),
    sa.Column('role_name', sa.Text(), nullable=True),
    sa.Column('role_session_name', sa.Text(), nullable=True),
    sa.Column('access_key_id', sa.Text(), nullable=True),
    sa.Column('session_issuer_arn', sa.Text(), nullable=True),
    sa.Column('invoked_by', sa.Text(), nullable=True),
    sa.Column('source_ip', sa.Text(), nullable=True),
    sa.Column('user_agent', sa.Text(), nullable=True),
    sa.Column('error_code', sa.Text(), nullable=True),
    sa.Column('error_message', sa.Text(), nullable=True),
    sa.Column('request_id', sa.Text(), nullable=True),
    sa.Column('recipient_account_id', sa.Text(), nullable=True),
    sa.Column('shared_event_id', sa.Text(), nullable=True),
    sa.Column('request_parameters', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    sa.Column('response_elements', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    sa.Column('resources', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    sa.Column('raw', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('raw_sha256', sa.Text(), nullable=False),
    sa.Column('imported_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('phase', sa.Text(), nullable=True),
    sa.Column('actor_class', sa.Text(), nullable=True),
    sa.Column('error_class', sa.Text(), nullable=True),
    sa.Column('run_session_id', sa.Text(), nullable=True),
    sa.Column('human_task_id', sa.Text(), nullable=True),
    sa.Column('is_training', sa.Boolean(), nullable=True),
    sa.Column('exclude_reason', sa.Text(), nullable=True),
    sa.Column('labels_version', sa.Integer(), nullable=True),
    sa.Column('session_id', sa.Text(), nullable=True),
    sa.Column('seq', sa.Integer(), nullable=True),
    sa.ForeignKeyConstraint(['session_id'], ['sessions.session_id'], name=op.f('fk_events_session_id_sessions'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('dataset', 'event_id', name=op.f('pk_events'))
    )
    op.create_index(op.f('ix_events_event_time'), 'events', ['event_time'], unique=False)
    op.create_index(op.f('ix_events_request_id'), 'events', ['request_id'], unique=False)
    op.create_index(op.f('ix_events_run_session_id'), 'events', ['run_session_id'], unique=False)
    op.create_index(op.f('ix_events_session_id_seq'), 'events', ['session_id', 'seq'], unique=False)
    op.create_table('generator_invocations',
    sa.Column('origin', sa.Text(), nullable=False),
    sa.Column('marker_key', sa.Text(), nullable=False),
    sa.Column('persona', sa.Text(), nullable=False),
    sa.Column('scheduled_time', sa.DateTime(timezone=True), nullable=False),
    sa.Column('received_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('status', sa.Text(), nullable=True),
    sa.Column('reason', sa.Text(), nullable=True),
    sa.Column('probability', sa.Float(), nullable=True),
    sa.Column('session_id', sa.Text(), nullable=True),
    sa.Column('trigger', sa.Text(), nullable=True),
    sa.Column('generator_version', sa.Text(), nullable=True),
    sa.Column('raw', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('file_id', sa.BigInteger(), nullable=True),
    sa.CheckConstraint("origin IN ('lambda', 'laptop')", name=op.f('ck_generator_invocations_origin')),
    sa.ForeignKeyConstraint(['file_id'], ['ingest_files.id'], name=op.f('fk_generator_invocations_file_id_ingest_files'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('origin', 'marker_key', name=op.f('pk_generator_invocations'))
    )
    op.create_index(op.f('ix_generator_invocations_session_id'), 'generator_invocations', ['session_id'], unique=False)
    op.create_table('generator_runs',
    sa.Column('session_id', sa.Text(), nullable=False),
    sa.Column('origin', sa.Text(), nullable=False),
    sa.Column('persona', sa.Text(), nullable=False),
    sa.Column('trigger', sa.Text(), nullable=False),
    sa.Column('role_session_name', sa.Text(), nullable=False),
    sa.Column('assume_role_request_id', sa.Text(), nullable=True),
    sa.Column('scheduled_time', sa.DateTime(timezone=True), nullable=True),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('ended_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('calls', sa.Integer(), nullable=True),
    sa.Column('has_error', sa.Boolean(), nullable=True),
    sa.Column('truncated', sa.Boolean(), nullable=True),
    sa.Column('chains', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    sa.Column('generator_version', sa.Text(), nullable=True),
    sa.Column('generator_build', sa.Text(), nullable=True),
    sa.Column('marker_key', sa.Text(), nullable=True),
    sa.Column('raw', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('file_id', sa.BigInteger(), nullable=True),
    sa.CheckConstraint("origin IN ('lambda', 'laptop')", name=op.f('ck_generator_runs_origin')),
    sa.ForeignKeyConstraint(['file_id'], ['ingest_files.id'], name=op.f('fk_generator_runs_file_id_ingest_files'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('session_id', name=op.f('pk_generator_runs')),
    sa.UniqueConstraint('role_session_name', name=op.f('uq_generator_runs_role_session_name'))
    )
    op.create_table('human_plans',
    sa.Column('week', sa.Text(), nullable=False),
    sa.Column('plan_version', sa.Integer(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('bot_version', sa.Text(), nullable=True),
    sa.Column('raw', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('file_id', sa.BigInteger(), nullable=True),
    sa.ForeignKeyConstraint(['file_id'], ['ingest_files.id'], name=op.f('fk_human_plans_file_id_ingest_files'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('week', name=op.f('pk_human_plans'))
    )
    op.create_table('human_task_events',
    sa.Column('object_key', sa.Text(), nullable=False),
    sa.Column('task_id', sa.Text(), nullable=False),
    sa.Column('event', sa.Text(), nullable=False),
    sa.Column('at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('received_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('card_id', sa.Text(), nullable=True),
    sa.Column('rare', sa.Boolean(), nullable=True),
    sa.Column('update_id', sa.BigInteger(), nullable=True),
    sa.Column('bot_version', sa.Text(), nullable=True),
    sa.Column('raw', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('file_id', sa.BigInteger(), nullable=True),
    sa.ForeignKeyConstraint(['file_id'], ['ingest_files.id'], name=op.f('fk_human_task_events_file_id_ingest_files'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('object_key', name=op.f('pk_human_task_events'))
    )
    op.create_index(op.f('ix_human_task_events_task_id'), 'human_task_events', ['task_id'], unique=False)
    op.create_table('event_sources',
    sa.Column('dataset', sa.Text(), nullable=False),
    sa.Column('event_id', sa.Text(), nullable=False),
    sa.Column('file_id', sa.BigInteger(), nullable=False),
    sa.Column('source', sa.Text(), nullable=False),
    sa.Column('run_id', sa.Text(), nullable=True),
    sa.Column('content_sha256', sa.Text(), nullable=False),
    sa.Column('imported_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.ForeignKeyConstraint(['dataset', 'event_id'], ['events.dataset', 'events.event_id'], name=op.f('fk_event_sources_dataset_event_id_events'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['file_id'], ['ingest_files.id'], name=op.f('fk_event_sources_file_id_ingest_files'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('dataset', 'event_id', 'file_id', name=op.f('pk_event_sources'))
    )
    op.create_index(op.f('ix_event_sources_file_id'), 'event_sources', ['file_id'], unique=False)
    op.create_table('generator_calls',
    sa.Column('session_id', sa.Text(), nullable=False),
    sa.Column('call_no', sa.Integer(), nullable=False),
    sa.Column('t', sa.DateTime(timezone=True), nullable=False),
    sa.Column('service', sa.Text(), nullable=False),
    sa.Column('operation', sa.Text(), nullable=False),
    sa.Column('region', sa.Text(), nullable=True),
    sa.Column('step', sa.Text(), nullable=True),
    sa.Column('request_id', sa.Text(), nullable=True),
    sa.Column('http_status', sa.Integer(), nullable=True),
    sa.Column('error', sa.Text(), nullable=True),
    sa.Column('duration_ms', sa.Integer(), nullable=True),
    sa.Column('retry_attempts', sa.Integer(), nullable=True),
    sa.Column('event_id', sa.Text(), nullable=True),
    sa.Column('raw', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.ForeignKeyConstraint(['session_id'], ['generator_runs.session_id'], name=op.f('fk_generator_calls_session_id_generator_runs'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('session_id', 'call_no', name=op.f('pk_generator_calls'))
    )
    op.create_index(op.f('ix_generator_calls_request_id'), 'generator_calls', ['request_id'], unique=False)

def downgrade() -> None:
    op.drop_index(op.f('ix_generator_calls_request_id'), table_name='generator_calls')
    op.drop_table('generator_calls')
    op.drop_index(op.f('ix_event_sources_file_id'), table_name='event_sources')
    op.drop_table('event_sources')
    op.drop_index(op.f('ix_human_task_events_task_id'), table_name='human_task_events')
    op.drop_table('human_task_events')
    op.drop_table('human_plans')
    op.drop_table('generator_runs')
    op.drop_index(op.f('ix_generator_invocations_session_id'), table_name='generator_invocations')
    op.drop_table('generator_invocations')
    op.drop_index(op.f('ix_events_session_id_seq'), table_name='events')
    op.drop_index(op.f('ix_events_run_session_id'), table_name='events')
    op.drop_index(op.f('ix_events_request_id'), table_name='events')
    op.drop_index(op.f('ix_events_event_time'), table_name='events')
    op.drop_table('events')
    op.drop_table('eh_exports')
    op.drop_index(op.f('ix_sessions_dataset_started_at'), table_name='sessions')
    op.drop_table('sessions')
    op.drop_table('meta')
    op.drop_table('ingest_files')
    op.drop_table('human_tasks')
