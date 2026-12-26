from __future__ import annotations

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
    Index,
    Integer,
    MetaData,
    PrimaryKeyConstraint,
    Table,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB

DATASET_OWN = "own"
DATASET_FLAWS = "flaws"
ORIGINS = ("lambda", "laptop")

NAMING_CONVENTION = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_N_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

metadata = MetaData(naming_convention=NAMING_CONVENTION)

def _ts(name: str, **kwargs) -> Column:
    return Column(name, DateTime(timezone=True), **kwargs)

def _created(name: str = "imported_at") -> Column:
    return _ts(name, nullable=False, server_default=func.now())

def _file_ref() -> Column:
    return Column("file_id", BigInteger, ForeignKey("ingest_files.id", ondelete="SET NULL"))

_ORIGIN_CHECK = "origin IN ('lambda', 'laptop')"

meta = Table(
    "meta", metadata,
    Column("key", Text, primary_key=True),
    Column("value", JSONB, nullable=False),
    _created("updated_at"),
)

ingest_files = Table(
    "ingest_files", metadata,
    Column("id", BigInteger, Identity(), primary_key=True),
    Column("source", Text, nullable=False),
    Column("path", Text, nullable=False, unique=True),
    Column("size", BigInteger, nullable=False),
    Column("sha256", Text, nullable=False),
    _ts("last_modified"),
    Column("records", Integer),
    _ts("event_time_min"),
    _ts("event_time_max"),
    Column("status", Text, nullable=False),
    Column("error", Text),
    _created(),
)

events = Table(
    "events", metadata,
    Column("dataset", Text, nullable=False),
    Column("event_id", Text, nullable=False),
    _ts("event_time", nullable=False),
    Column("event_source", Text, nullable=False),
    Column("event_name", Text, nullable=False),
    Column("event_name_base", Text, nullable=False),
    Column("aws_region", Text),
    Column("event_category", Text),
    Column("event_type", Text),
    Column("read_only", Boolean),
    Column("management_event", Boolean),
    Column("identity_type", Text),
    Column("identity_arn", Text),
    Column("principal_id", Text),
    Column("account_id", Text),
    Column("role_name", Text),
    Column("role_session_name", Text),
    Column("access_key_id", Text),
    Column("session_issuer_arn", Text),
    Column("invoked_by", Text),
    Column("source_ip", Text),
    Column("user_agent", Text),
    Column("error_code", Text),
    Column("error_message", Text),
    Column("request_id", Text),
    Column("recipient_account_id", Text),
    Column("shared_event_id", Text),
    Column("request_parameters", JSONB),
    Column("response_elements", JSONB),
    Column("resources", JSONB),
    Column("raw", JSONB, nullable=False),
    Column("raw_sha256", Text, nullable=False),
    _created(),
    Column("phase", Text),
    Column("actor_class", Text),
    Column("error_class", Text),
    Column("run_session_id", Text),
    Column("human_task_id", Text),
    Column("is_training", Boolean),
    Column("exclude_reason", Text),
    Column("labels_version", Integer),
    Column("session_id", Text, ForeignKey("sessions.session_id", ondelete="SET NULL")),
    Column("seq", Integer),
    PrimaryKeyConstraint("dataset", "event_id"),
    Index(None, "event_time"),
    Index(None, "dataset", "event_time"),
    Index(None, "request_id"),
    Index(None, "run_session_id"),
    Index(None, "session_id", "seq"),
)

event_sources = Table(
    "event_sources", metadata,
    Column("dataset", Text, nullable=False),
    Column("event_id", Text, nullable=False),
    Column("file_id", BigInteger, ForeignKey("ingest_files.id", ondelete="CASCADE"), nullable=False),
    Column("source", Text, nullable=False),
    Column("run_id", Text),
    Column("content_sha256", Text, nullable=False),
    _created(),
    PrimaryKeyConstraint("dataset", "event_id", "file_id"),
    ForeignKeyConstraint(["dataset", "event_id"], ["events.dataset", "events.event_id"],
                         ondelete="CASCADE"),
    Index(None, "file_id"),
)

eh_exports = Table(
    "eh_exports", metadata,
    Column("region", Text, nullable=False),
    Column("run_id", Text, nullable=False),
    _ts("window_start", nullable=False),
    _ts("window_end", nullable=False),
    _ts("started_at"),
    _ts("finished_at"),
    Column("events", Integer),
    Column("requests", Integer),
    Column("trigger", Text),
    Column("tool", Text),
    Column("caller_arn", Text),
    Column("content_sha256", Text),
    Column("manifest", JSONB, nullable=False),
    _file_ref(),
    PrimaryKeyConstraint("region", "run_id"),
)

generator_runs = Table(
    "generator_runs", metadata,
    Column("session_id", Text, primary_key=True),
    Column("origin", Text, nullable=False),
    Column("persona", Text, nullable=False),
    Column("trigger", Text, nullable=False),
    Column("role_session_name", Text, nullable=False, unique=True),
    Column("assume_role_request_id", Text),
    _ts("scheduled_time"),
    _ts("started_at", nullable=False),
    _ts("ended_at"),
    Column("calls", Integer),
    Column("has_error", Boolean),
    Column("truncated", Boolean),
    Column("chains", JSONB),
    Column("generator_version", Text),
    Column("generator_build", Text),
    Column("marker_key", Text),
    Column("raw", JSONB, nullable=False),
    _file_ref(),
    CheckConstraint(_ORIGIN_CHECK, name="origin"),
)

generator_calls = Table(
    "generator_calls", metadata,
    Column("session_id", Text, ForeignKey("generator_runs.session_id", ondelete="CASCADE"),
           nullable=False),
    Column("call_no", Integer, nullable=False),
    _ts("t", nullable=False),
    Column("service", Text, nullable=False),
    Column("operation", Text, nullable=False),
    Column("region", Text),
    Column("step", Text),
    Column("request_id", Text),
    Column("http_status", Integer),
    Column("error", Text),
    Column("duration_ms", Integer),
    Column("retry_attempts", Integer),
    Column("event_id", Text),
    Column("raw", JSONB, nullable=False),
    PrimaryKeyConstraint("session_id", "call_no"),
    Index(None, "request_id"),
)

generator_invocations = Table(
    "generator_invocations", metadata,
    Column("origin", Text, nullable=False),
    Column("marker_key", Text, nullable=False),
    Column("persona", Text, nullable=False),
    _ts("scheduled_time"),
    _ts("received_at"),
    _ts("finished_at"),
    Column("status", Text),
    Column("reason", Text),
    Column("probability", Float),
    Column("session_id", Text),
    Column("trigger", Text),
    Column("generator_version", Text),
    Column("raw", JSONB, nullable=False),
    _file_ref(),
    PrimaryKeyConstraint("origin", "marker_key"),
    CheckConstraint(_ORIGIN_CHECK, name="origin"),
    Index(None, "session_id"),
)

human_plans = Table(
    "human_plans", metadata,
    Column("week", Text, primary_key=True),
    Column("plan_version", Integer),
    _ts("created_at"),
    Column("bot_version", Text),
    Column("raw", JSONB, nullable=False),
    _file_ref(),
)

human_task_events = Table(
    "human_task_events", metadata,
    Column("object_key", Text, primary_key=True),
    Column("task_id", Text, nullable=False),
    Column("event", Text, nullable=False),
    _ts("at", nullable=False),
    _ts("received_at"),
    Column("card_id", Text),
    Column("rare", Boolean),
    Column("update_id", BigInteger),
    Column("bot_version", Text),
    Column("raw", JSONB, nullable=False),
    _file_ref(),
    Index(None, "task_id"),
)

human_tasks = Table(
    "human_tasks", metadata,
    Column("task_id", Text, primary_key=True),
    Column("card_id", Text),
    Column("planned", Boolean, nullable=False),
    Column("week", Text),
    _ts("scheduled_start"),
    Column("minutes", Integer),
    Column("rare", Boolean),
    _ts("card_sent_at"),
    _ts("started_at"),
    _ts("done_at"),
    _ts("window_start"),
    _ts("window_end"),
    Column("window_complete", Boolean),
    Column("outcome", Text),
)

sessions = Table(
    "sessions", metadata,
    Column("session_id", Text, primary_key=True),
    Column("dataset", Text, nullable=False),
    Column("actor_key", Text, nullable=False),
    _ts("started_at", nullable=False),
    _ts("ended_at", nullable=False),
    Column("events", Integer, nullable=False),
    Column("first_event_id", Text, nullable=False),
    Column("end_reason", Text),
    Column("run_session_id", Text),
    Column("human_task_id", Text),
    Column("algorithm_version", Integer, nullable=False),
    Index(None, "dataset", "started_at"),
    Index(None, "dataset", "ended_at"),
)

APP_ROLES = ("admin", "analyst")
PRIORITIES = ("high", "medium", "low")
SCORE_THRESHOLD_TIERS = ("strict_005", "sensitive_01", "rules_only", "normal")
INCIDENT_THRESHOLD_TIERS = ("strict_005", "sensitive_01", "rules_only")
INCIDENT_STATUSES = ("open", "acknowledged", "resolved", "false_positive", "suppressed")
REPLAY_RUN_STATUSES = ("pending", "running", "paused", "completed", "stopped")
REPLAY_ITEM_STATUSES = ("pending", "scored", "skipped")
LLM_PROFILES = ("cloud-redacted", "local-detailed")
LLM_TRIAGE_LABELS = ("likely_benign", "needs_review", "likely_malicious")
ACTOR_ENTITY_TYPES = ("human", "service", "automation", "admin", "unknown")
ACTOR_CRITICALITIES = ("critical", "high", "normal", "low")
ACTOR_SENSITIVITY_MODES = ("inherit", "strict_005", "sensitive_01", "custom")
LLM_REPORT_TYPES = ("actor_summary", "period_summary")
NOTIFICATION_CHANNEL_TYPES = ("telegram", "email", "webhook")
NOTIFICATION_EVENT_TYPES = ("incident_created", "incident_escalated", "test")
NOTIFICATION_DELIVERY_STATUSES = ("sent", "failed", "skipped")

app_users = Table(
    "app_users", metadata,
    Column("id", BigInteger, Identity(), primary_key=True),
    Column("username", Text, nullable=False, unique=True),
    Column("password_hash", Text, nullable=False),
    Column("role", Text, nullable=False, server_default=text("'analyst'")),
    Column("is_active", Boolean, nullable=False, server_default=text("true")),
    _created("created_at"),
    _ts("disabled_at"),
    CheckConstraint("role IN ('admin', 'analyst')", name="role"),
)

auth_sessions = Table(
    "auth_sessions", metadata,
    Column("id", BigInteger, Identity(), primary_key=True),
    Column("user_id", BigInteger, ForeignKey("app_users.id", ondelete="CASCADE"), nullable=False),
    Column("token_hash", Text, nullable=False, unique=True),
    _created("created_at"),
    _ts("expires_at", nullable=False),
    _ts("revoked_at"),
    _created("last_seen_at"),
    Index(None, "user_id"),
    Index(None, "expires_at"),
)

worker_state = Table(
    "worker_state", metadata,
    Column("worker_name", Text, primary_key=True),
    Column("ready", Boolean, nullable=False, server_default=text("false")),
    Column("bundle_sha256", Text),
    Column("slice_name", Text),
    Column("slice_sha256", Text),
    Column("ip_ranges_sha256", Text),
    Column("models_json", JSONB),
    Column("validation_error", Text),
    _ts("started_at"),
    _ts("last_heartbeat"),
    _ts("last_run_at"),
    _ts("checkpoint_at"),
    Column("checkpoint_session_id", Text),
    Column("scored_sessions", Integer, nullable=False, server_default=text("0")),
    Column("incidents_created", Integer, nullable=False, server_default=text("0")),
    Column("incidents_suppressed", Integer, nullable=False, server_default=text("0")),
    _created("updated_at"),
)

suppression_rules = Table(
    "suppression_rules", metadata,
    Column("id", BigInteger, Identity(), primary_key=True),
    Column("actor_pattern", Text, nullable=False),
    Column("token_signature", Text, nullable=False),
    Column("reason", Text, nullable=False),
    _ts("expires_at", nullable=False),
    Column("is_active", Boolean, nullable=False, server_default=text("true")),
    Column("created_by", BigInteger, ForeignKey("app_users.id", ondelete="SET NULL")),
    _created("created_at"),
    _ts("deactivated_at"),
    Column("deactivated_by", BigInteger, ForeignKey("app_users.id", ondelete="SET NULL")),
    Column("hit_count", Integer, nullable=False, server_default=text("0")),
    _ts("last_hit_at"),
    Index(None, "is_active", "expires_at"),
    Index(None, "actor_pattern"),
)

session_scores = Table(
    "session_scores", metadata,
    Column("id", BigInteger, Identity(), primary_key=True),
    Column("session_id", Text, ForeignKey("sessions.session_id", ondelete="CASCADE"), nullable=False),
    Column("bundle_sha256", Text, nullable=False),
    Column("dataset", Text, nullable=False),
    Column("event_count", Integer, nullable=False),
    Column("filtered_event_count", Integer, nullable=False),
    Column("skipped_empty", Boolean, nullable=False, server_default=text("false")),
    Column("events_fingerprint", Text, nullable=False),
    _created("scored_at"),
    Column("lstm_mean", Float),
    Column("lstm_max", Float),
    Column("lstm_thr_01", Float),
    Column("lstm_thr_005", Float),
    Column("lstm_alert_01", Boolean, nullable=False, server_default=text("false")),
    Column("lstm_alert_005", Boolean, nullable=False, server_default=text("false")),
    Column("markov_mean", Float),
    Column("markov_max", Float),
    Column("markov_thr_01", Float),
    Column("markov_thr_005", Float),
    Column("markov_alert_01", Boolean, nullable=False, server_default=text("false")),
    Column("markov_alert_005", Boolean, nullable=False, server_default=text("false")),
    Column("r1_count", Integer, nullable=False, server_default=text("0")),
    Column("r2_count", Integer, nullable=False, server_default=text("0")),
    Column("r3_count", Integer, nullable=False, server_default=text("0")),
    Column("r1_alert", Boolean, nullable=False, server_default=text("false")),
    Column("r2_alert", Boolean, nullable=False, server_default=text("false")),
    Column("r3_alert", Boolean, nullable=False, server_default=text("false")),
    Column("priority", Text),
    Column("priority_reason", Text),
    Column("threshold_tier", Text, nullable=False),
    Column("signature_hash", Text),
    Column("signature_summary", Text),
    Column("windows_json", JSONB),
    Column("rules_detail_json", JSONB),
    UniqueConstraint("session_id", "bundle_sha256"),
    CheckConstraint("priority IS NULL OR priority IN ('high', 'medium', 'low')", name="priority"),
    CheckConstraint("threshold_tier IN ('strict_005', 'sensitive_01', 'rules_only', 'normal')",
                    name="threshold_tier"),
    Index(None, "dataset", "scored_at"),
    Index(None, "dataset", "threshold_tier"),
    Index(None, "dataset", "priority"),
)

incidents = Table(
    "incidents", metadata,
    Column("id", BigInteger, Identity(), primary_key=True),
    Column("session_id", Text, ForeignKey("sessions.session_id", ondelete="CASCADE"), nullable=False),
    Column("bundle_sha256", Text, nullable=False),
    Column("dataset", Text, nullable=False),
    Column("actor_key", Text, nullable=False),
    _ts("session_started_at", nullable=False),
    Column("priority", Text, nullable=False),
    Column("priority_reason", Text),
    Column("threshold_tier", Text, nullable=False),
    Column("signature_hash", Text, nullable=False),
    Column("signature_summary", Text),
    Column("status", Text, nullable=False, server_default=text("'open'")),
    Column("suppressed_by_rule_id", BigInteger, ForeignKey("suppression_rules.id", ondelete="SET NULL")),
    Column("analyst_note", Text),
    _created("created_at"),
    _created("updated_at"),
    _ts("resolved_at"),
    Column("resolved_by", BigInteger, ForeignKey("app_users.id", ondelete="SET NULL")),
    UniqueConstraint("session_id", "bundle_sha256"),
    CheckConstraint("priority IN ('high', 'medium', 'low')", name="priority"),
    CheckConstraint("threshold_tier IN ('strict_005', 'sensitive_01', 'rules_only')",
                    name="threshold_tier"),
    CheckConstraint("status IN ('open', 'acknowledged', 'resolved', 'false_positive', 'suppressed')",
                    name="status"),
    Index(None, "dataset", "status", "priority"),
    Index(None, "signature_hash", "session_started_at"),
    Index(None, "session_started_at"),
)

replay_runs = Table(
    "replay_runs", metadata,
    Column("id", BigInteger, Identity(), primary_key=True),
    Column("name", Text),
    Column("source_batch", Text, nullable=False),
    Column("include_background", Boolean, nullable=False, server_default=text("true")),
    Column("background_limit", Integer, nullable=False, server_default=text("20")),
    Column("speed", Float, nullable=False, server_default=text("1.0")),
    Column("status", Text, nullable=False, server_default=text("'pending'")),
    Column("total_sessions", Integer, nullable=False, server_default=text("0")),
    Column("processed_sessions", Integer, nullable=False, server_default=text("0")),
    Column("pending_steps", Integer, nullable=False, server_default=text("0")),
    Column("bundle_sha256", Text),
    Column("error", Text),
    Column("created_by", BigInteger, ForeignKey("app_users.id", ondelete="SET NULL")),
    _created("created_at"),
    _ts("started_at"),
    _ts("finished_at"),
    _created("updated_at"),
    CheckConstraint("speed > 0", name="speed"),
    CheckConstraint("status IN ('pending', 'running', 'paused', 'completed', 'stopped')", name="status"),
    Index(None, "status", "updated_at"),
)

replay_items = Table(
    "replay_items", metadata,
    Column("id", BigInteger, Identity(), primary_key=True),
    Column("run_id", BigInteger, ForeignKey("replay_runs.id", ondelete="CASCADE"), nullable=False),
    Column("seq_no", Integer, nullable=False),
    Column("session_id", Text, ForeignKey("sessions.session_id", ondelete="CASCADE"), nullable=False),
    Column("dataset", Text, nullable=False),
    Column("is_attack", Boolean, nullable=False, server_default=text("false")),
    Column("scenario_name", Text),
    Column("status", Text, nullable=False, server_default=text("'pending'")),
    _ts("replayed_at"),
    Column("priority", Text),
    Column("threshold_tier", Text),
    Column("score_json", JSONB),
    UniqueConstraint("run_id", "seq_no"),
    UniqueConstraint("run_id", "session_id"),
    CheckConstraint("status IN ('pending', 'scored', 'skipped')", name="status"),
    CheckConstraint("priority IS NULL OR priority IN ('high', 'medium', 'low')", name="priority"),
    CheckConstraint("threshold_tier IS NULL OR threshold_tier IN ('strict_005', 'sensitive_01', 'rules_only', 'normal')",
                    name="threshold_tier"),
    Index(None, "run_id", "status", "seq_no"),
)

llm_analyses = Table(
    "llm_analyses", metadata,
    Column("id", BigInteger, Identity(), primary_key=True),
    Column("incident_id", BigInteger, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False),
    Column("score_fingerprint", Text, nullable=False),
    Column("profile", Text, nullable=False),
    Column("provider_model", Text, nullable=False),
    Column("prompt_summary_json", JSONB, nullable=False),
    Column("triage_label", Text, nullable=False),
    Column("response_text", Text, nullable=False),
    _created("created_at"),
    Column("created_by", BigInteger, ForeignKey("app_users.id", ondelete="SET NULL")),
    UniqueConstraint("incident_id", "score_fingerprint", "profile", "provider_model",
                     name="uq_llm_analyses_cache_key"),
    CheckConstraint("profile IN ('cloud-redacted', 'local-detailed')", name="profile"),
    CheckConstraint("triage_label IN ('likely_benign', 'needs_review', 'likely_malicious')",
                    name="triage_label"),
    Index(None, "incident_id", "created_at"),
)

actor_profiles = Table(
    "actor_profiles", metadata,
    Column("principal_key", Text, primary_key=True),
    Column("display_name", Text),
    Column("entity_type", Text, nullable=False, server_default=text("'unknown'")),
    Column("criticality", Text, nullable=False, server_default=text("'normal'")),
    Column("owner_team", Text),
    Column("description", Text),
    Column("tags_json", JSONB, nullable=False, server_default=text("'[]'::jsonb")),
    Column("sensitivity_mode", Text, nullable=False, server_default=text("'inherit'")),
    Column("lstm_thr_override", Float),
    Column("markov_thr_override", Float),
    Column("tuning_reason", Text),
    _ts("maintenance_until"),
    Column("maintenance_reason", Text),
    _created("created_at"),
    _created("updated_at"),
    Column("updated_by", BigInteger, ForeignKey("app_users.id", ondelete="SET NULL")),
    CheckConstraint(
        "entity_type IN ('human', 'service', 'automation', 'admin', 'unknown')",
        name="entity_type",
    ),
    CheckConstraint(
        "criticality IN ('critical', 'high', 'normal', 'low')",
        name="criticality",
    ),
    CheckConstraint(
        "sensitivity_mode IN ('inherit', 'strict_005', 'sensitive_01', 'custom')",
        name="sensitivity_mode",
    ),
    CheckConstraint(
        "lstm_thr_override IS NULL OR lstm_thr_override > 0",
        name="lstm_thr",
    ),
    CheckConstraint(
        "markov_thr_override IS NULL OR markov_thr_override > 0",
        name="markov_thr",
    ),
    Index(None, "criticality"),
    Index(None, "sensitivity_mode"),
)

llm_reports = Table(
    "llm_reports", metadata,
    Column("id", BigInteger, Identity(), primary_key=True),
    Column("report_type", Text, nullable=False),
    Column("target_key", Text, nullable=False),
    Column("data_fingerprint", Text, nullable=False),
    Column("profile", Text, nullable=False),
    Column("provider_model", Text, nullable=False),
    Column("prompt_summary_json", JSONB, nullable=False),
    Column("response_text", Text, nullable=False),
    _created("created_at"),
    Column("created_by", BigInteger, ForeignKey("app_users.id", ondelete="SET NULL")),
    UniqueConstraint(
        "report_type", "target_key", "data_fingerprint", "profile", "provider_model",
        name="uq_llm_reports_cache_key",
    ),
    CheckConstraint("report_type IN ('actor_summary', 'period_summary')", name="report_type"),
    CheckConstraint("profile IN ('cloud-redacted', 'local-detailed')", name="profile"),
    Index(None, "report_type", "target_key", "created_at"),
)

notification_channels = Table(
    "notification_channels", metadata,
    Column("id", BigInteger, Identity(), primary_key=True),
    Column("name", Text, nullable=False, unique=True),
    Column("channel_type", Text, nullable=False),
    Column("enabled", Boolean, nullable=False, server_default=text("true")),
    Column("min_priority", Text, nullable=False, server_default=text("'high'")),
    Column("notify_on_suppressed", Boolean, nullable=False, server_default=text("false")),
    Column("cooldown_minutes", Integer, nullable=False, server_default=text("5")),
    Column("max_per_hour", Integer, nullable=False, server_default=text("20")),
    Column("config_json", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("secret_ref", Text),
    Column("secret_value", Text),
    Column("secret_hint", Text),
    _created("created_at"),
    _created("updated_at"),
    Column("updated_by", BigInteger, ForeignKey("app_users.id", ondelete="SET NULL")),
    CheckConstraint("channel_type IN ('telegram', 'email', 'webhook')", name="channel_type"),
    CheckConstraint("min_priority IN ('high', 'medium', 'low')", name="min_priority"),
    CheckConstraint("cooldown_minutes >= 0", name="cooldown"),
    CheckConstraint("max_per_hour >= 1", name="max_per_hour"),
    Index(None, "enabled", "channel_type"),
)

notification_deliveries = Table(
    "notification_deliveries", metadata,
    Column("id", BigInteger, Identity(), primary_key=True),
    Column("channel_id", BigInteger, ForeignKey("notification_channels.id", ondelete="CASCADE"), nullable=False),
    Column("incident_id", BigInteger, ForeignKey("incidents.id", ondelete="SET NULL")),
    Column("event_type", Text, nullable=False),
    Column("status", Text, nullable=False),
    Column("http_status", Integer),
    Column("error_message", Text),
    _created("created_at"),
    CheckConstraint("event_type IN ('incident_created', 'incident_escalated', 'test')", name="event_type"),
    CheckConstraint("status IN ('sent', 'failed', 'skipped')", name="status"),
    Index(None, "channel_id", "created_at"),
    Index(None, "channel_id", "incident_id", "event_type"),
)

app_settings = Table(
    "app_settings", metadata,
    Column("key", Text, primary_key=True),
    Column("value_json", JSONB, nullable=False),
    _created("updated_at"),
    Column("updated_by", BigInteger, ForeignKey("app_users.id", ondelete="SET NULL")),
)
