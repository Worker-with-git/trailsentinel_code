export type Priority = "high" | "medium" | "low";
export type ThresholdTier = "strict_005" | "sensitive_01" | "rules_only" | "normal";
export type IncidentStatus = "open" | "acknowledged" | "resolved" | "false_positive" | "suppressed";
export type IncidentMode = "strict" | "sensitive" | "all";
export type ReplayMixMode = "interleaved" | "chronological" | "attacks_first";
export type ReplayStatus = "pending" | "running" | "paused" | "completed" | "stopped";
export type ReplayItemStatus = "pending" | "scored" | "skipped";

export interface AuthUser {
  id: number;
  username: string;
  role: string;
  is_active: boolean;
  created_at: string;
}

export interface AuthSessionResponse {
  user: AuthUser;
  session: {
    created_at: string;
    expires_at: string;
  };
}

export interface HealthResponse {
  status: "ok" | "degraded";
  db: string;
  worker_ready: boolean;
}

export interface PostCutMetric {
  alerts: number;
  rate: number | null;
}

export interface PostCutSummary {
  cut: string;
  dataset: string;
  total_sessions: number;
  evaluated_sessions: number;
  skipped_empty: number;
  lstm_01: PostCutMetric;
  lstm_005: PostCutMetric;
  markov_01: PostCutMetric;
  markov_005: PostCutMetric;
  both_01: PostCutMetric;
  both_005: PostCutMetric;
  rules: {
    r1: number;
    r2: number;
    r3: number;
  };
  priorities: {
    high: number;
    medium: number;
    low: number;
    incidents_total: number;
    high_rate: number | null;
    incidents_rate: number | null;
  };
}

export interface IncidentsSummary {
  total: number;
  by_priority: Record<string, number>;
  by_status: Record<string, number>;
  active_by_priority: Record<string, number>;
}

export interface DatasetStorageStat {
  sessions: number;
  events: number;
  first_at: string | null;
  last_at: string | null;
  open_sessions: number;
}

export interface StatusResponse {
  generated_at: string;
  worker: {
    worker_name: string;
    ready: boolean;
    validation_error: string | null;
    bundle_sha256: string | null;
    slice_name: string | null;
    slice_sha256: string | null;
    ip_ranges_sha256: string | null;
    models: Record<string, unknown> | null;
    started_at: string | null;
    last_heartbeat: string | null;
    last_run_at: string | null;
    checkpoint_at: string | null;
    checkpoint_session_id: string | null;
    scored_sessions: number;
    incidents_created: number;
    incidents_suppressed: number;
    updated_at: string | null;
  };
  post_cut_summary: PostCutSummary | null;
  storage: {
    datasets: Record<string, DatasetStorageStat>;
    ingest_files: {
      total: number;
      errors: number;
      last_imported_at: string | null;
    };
  };
  incidents: IncidentsSummary;
  suppressions: {
    total: number;
    active: number;
  };
  sync: Record<string, unknown> | null;
  llm?: LlmStatusInfo;
}

export interface EventRow {
  dataset: string;
  event_id: string;
  event_time: string;
  token: string;
  event_source: string | null;
  event_name: string | null;
  event_name_base: string | null;
  aws_region: string | null;
  event_category: string | null;
  event_type: string | null;
  read_only: boolean | null;
  management_event: boolean | null;
  identity_type: string | null;
  identity_arn: string | null;
  role_name: string | null;
  role_session_name: string | null;
  invoked_by: string | null;
  source_ip: string | null;
  user_agent: string | null;
  error_code: string | null;
  error_class: string | null;
  actor_class: string | null;
  phase: string | null;
  is_training: boolean | null;
  session_id: string | null;
  seq: number | null;
  in_filtered_sequence?: boolean;
}

export interface EventDetail extends EventRow {
  principal_id: string | null;
  account_id: string | null;
  access_key_id: string | null;
  session_issuer_arn: string | null;
  error_message: string | null;
  request_id: string | null;
  recipient_account_id: string | null;
  shared_event_id: string | null;
  run_session_id: string | null;
  human_task_id: string | null;
  exclude_reason: string | null;
  raw_sha256: string | null;
  request_parameters: unknown;
  response_elements: unknown;
  resources: unknown;
  raw: unknown;
  sources: Array<{
    source: string;
    run_id: string | null;
    content_sha256: string | null;
    imported_at: string | null;
    relative_path: string | null;
  }>;
}

export interface EventsListResponse {
  items: EventRow[];
  limit: number;
  has_more: boolean;
  next_cursor: string | null;
}

export interface WindowExplanationItem {
  index: number;
  start: number;
  end: number;
  lstm_mean: number;
  lstm_max: number;
  max_event_index: number;
  max_event_id: string;
  max_event_token: string;
  contributions: Record<string, Record<string, number>>;
  markov_mean: number;
  markov_max: number;
  r1: number;
  r2: number;
  r3: number;
}

export interface WindowsDoc {
  size: number;
  step: number;
  filtered_event_ids: string[];
  session_window_starts: {
    lstm_mean: number;
    lstm_max: number;
    markov_mean: number;
    markov_max: number;
  };
  windows: WindowExplanationItem[];
}

export interface RuleSourceRef {
  id: string;
  title: string;
  url: string;
}

export interface R3TokenDetail {
  token: string;
  count: number;
  category: string;
  sources: RuleSourceRef[];
}

export interface RulesDetailDoc {
  r1: { count: number; alert: boolean; tokens: string[]; event_ids: string[] };
  r2: { count: number; alert: boolean; tokens: string[]; event_ids: string[] };
  r3: { count: number; alert: boolean; tokens: R3TokenDetail[]; event_ids: string[] };
}

export interface SessionScoreSummary {
  id?: number;
  bundle_sha256?: string;
  dataset?: string;
  event_count: number;
  filtered_event_count: number;
  skipped_empty: boolean;
  events_fingerprint?: string;
  scored_at?: string | null;
  lstm_mean: number | null;
  lstm_max: number | null;
  lstm_thr_01: number | null;
  lstm_thr_005: number | null;
  lstm_alert_01: boolean;
  lstm_alert_005: boolean;
  markov_mean: number | null;
  markov_max: number | null;
  markov_thr_01: number | null;
  markov_thr_005: number | null;
  markov_alert_01: boolean;
  markov_alert_005: boolean;
  r1_count: number;
  r2_count: number;
  r3_count: number;
  r1_alert: boolean;
  r2_alert: boolean;
  r3_alert: boolean;
  priority: Priority | null;
  priority_reason: string | null;
  priority_explanation: string | null;
  threshold_tier: ThresholdTier;
  signature_hash: string | null;
  signature_summary: string | null;
  windows?: WindowsDoc | null;
  rules_detail?: RulesDetailDoc | null;
}

export interface SessionListItem {
  session_id: string;
  dataset: string;
  actor_key: string;
  actor_display_name?: string | null;
  started_at: string;
  ended_at: string;
  duration_seconds: number;
  events: number;
  first_event_id: string | null;
  end_reason: string;
  run_session_id: string | null;
  human_task_id: string | null;
  score: SessionScoreSummary | null;
  incident: {
    id: number;
    status: IncidentStatus;
    priority: Priority;
  } | null;
}

export interface SessionsListResponse {
  items: SessionListItem[];
  limit: number;
  has_more: boolean;
  next_cursor: string | null;
  bundle_sha256: string | null;
}

export interface SessionDetailResponse {
  session_id: string;
  dataset: string;
  actor_key: string;
  actor_display_name?: string | null;
  started_at: string;
  ended_at: string;
  duration_seconds: number;
  events_count: number;
  first_event_id: string | null;
  end_reason: string;
  run_session_id: string | null;
  human_task_id: string | null;
  algorithm_version: number;
  human_task: {
    task_id: string;
    card_id: string | null;
    planned: boolean;
    week: string | null;
    window_start: string | null;
    window_end: string | null;
    window_complete: boolean | null;
    outcome: string | null;
  } | null;
  score: SessionScoreSummary | null;
  incident: {
    id: number;
    priority: Priority;
    priority_reason: string | null;
    priority_explanation: string | null;
    threshold_tier: ThresholdTier;
    status: IncidentStatus;
    suppressed_by_rule_id: number | null;
    analyst_note: string | null;
    created_at: string;
    updated_at: string;
    resolved_at: string | null;
  } | null;
  events: EventRow[];
  events_truncated: boolean;
}

export interface IncidentListItem {
  id: number;
  session_id: string;
  bundle_sha256: string;
  dataset: string;
  actor_key: string;
  actor_display_name?: string | null;
  session_started_at: string;
  priority: Priority;
  priority_reason: string | null;
  priority_explanation: string | null;
  threshold_tier: ThresholdTier;
  signature_hash: string;
  signature_summary: string | null;
  status: IncidentStatus;
  suppressed_by_rule_id: number | null;
  analyst_note: string | null;
  created_at: string;
  updated_at: string;
  resolved_at: string | null;
  resolved_by_username: string | null;
  scores: {
    lstm_mean: number | null;
    lstm_thr_01: number | null;
    lstm_thr_005: number | null;
    lstm_alert_01: boolean;
    lstm_alert_005: boolean;
    markov_mean: number | null;
    markov_thr_01: number | null;
    markov_thr_005: number | null;
    markov_alert_01: boolean;
    markov_alert_005: boolean;
    r1_count: number;
    r2_count: number;
    r3_count: number;
    event_count: number;
    filtered_event_count: number;
  };
  group_count: number;
  group_incident_ids: number[];
  group_first_at: string;
  group_last_at: string;
  group_statuses: Record<string, number>;
}

export interface IncidentsListResponse {
  items: IncidentListItem[];
  grouped: boolean;
  mode: IncidentMode;
  limit: number;
  offset: number;
  has_more: boolean;
  total_items: number;
  total_incidents: number;
  bundle_sha256: string | null;
  summary: IncidentsSummary;
}

export interface IncidentDetailResponse {
  id: number;
  session_id: string;
  bundle_sha256: string;
  dataset: string;
  actor_key: string;
  actor_display_name?: string | null;
  session_started_at: string;
  priority: Priority;
  priority_reason: string | null;
  priority_explanation: string | null;
  threshold_tier: ThresholdTier;
  signature_hash: string;
  signature_summary: string | null;
  status: IncidentStatus;
  suppressed_by_rule_id: number | null;
  suppression_rule: {
    id: number;
    actor_pattern: string;
    token_signature: string;
    reason: string;
    expires_at: string;
    is_active: boolean;
  } | null;
  analyst_note: string | null;
  created_at: string;
  updated_at: string;
  resolved_at: string | null;
  resolved_by_username: string | null;
  session: {
    session_id: string;
    started_at: string;
    ended_at: string;
    events: number;
    end_reason: string;
    run_session_id: string | null;
    human_task_id: string | null;
  } | null;
  score: SessionScoreSummary | null;
  related_incidents: Array<{
    id: number;
    session_id: string;
    session_started_at: string;
    priority: Priority;
    status: IncidentStatus;
  }>;
}

export interface SuppressionRuleItem {
  id: number;
  actor_pattern: string;
  token_signature: string;
  reason: string;
  expires_at: string;
  is_active: boolean;
  is_effective: boolean;
  created_by: number | null;
  created_by_username: string | null;
  created_at: string;
  deactivated_at: string | null;
  deactivated_by: number | null;
  deactivated_by_username: string | null;
  hit_count: number;
  last_hit_at: string | null;
}

export interface SuppressionsListResponse {
  items: SuppressionRuleItem[];
  total: number;
}

export interface ReplaySourceBatch {
  batch: string;
  sessions_count: number;
  events_count: number;
  attacks_count: number;
  benign_count: number;
  families: string[];
  attack_families: string[];
  has_manifest: boolean;
  time_min: string | null;
  time_max: string | null;
  recommended: boolean;
}

export interface ReplaySourcesResponse {
  batches: ReplaySourceBatch[];
  background: {
    dataset: string;
    total_sessions: number;
    available_non_empty_sessions: number;
    default_limit: number;
    max_limit: number;
  };
  mix_modes: ReplayMixMode[];
  default_mix_mode: ReplayMixMode;
  speed_range: { min: number; max: number; default: number };
  worker_ready: boolean;
  bundle_sha256: string | null;
}

export interface ReplayRunHeader {
  id: number;
  name: string;
  source_batch: string;
  include_background: boolean;
  background_limit: number;
  speed: number;
  status: ReplayStatus;
  total_sessions: number;
  processed_sessions: number;
  pending_steps: number;
  progress_pct: number;
  bundle_sha256: string | null;
  error: string | null;
  created_by: number | null;
  created_by_username: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  updated_at: string;
}

export interface ReplayRunListItem extends ReplayRunHeader {
  summary: {
    attacks_total: number;
    attacks_processed: number;
    attacks_detected_strict: number;
    attacks_detected_sensitive: number;
    benign_total: number;
    benign_processed: number;
    false_positives_strict: number;
    false_positives_sensitive: number;
    by_priority: Record<string, number>;
  };
}

export interface ReplayRunsListResponse {
  items: ReplayRunListItem[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

export interface ReplayFamilyMetric {
  family: string;
  is_attack: boolean;
  total: number;
  processed: number;
  detected_strict: number;
  detected_sensitive: number;
  detected_any: number;
  rate_strict: number | null;
  rate_sensitive: number | null;
}

export interface ReplayMetrics {
  total: number;
  processed: number;
  pending: number;
  scored: number;
  skipped: number;
  attacks_total: number;
  attacks_processed: number;
  attacks_detected_strict: number;
  attacks_detected_sensitive: number;
  attacks_detected_any: number;
  recall_strict: number | null;
  recall_sensitive: number | null;
  benign_total: number;
  benign_processed: number;
  false_positives_strict: number;
  false_positives_sensitive: number;
  false_positives_any: number;
  fpr_strict: number | null;
  fpr_sensitive: number | null;
  background: {
    total: number;
    processed: number;
    false_positives_strict: number;
    false_positives_sensitive: number;
    fpr_strict: number | null;
    fpr_sensitive: number | null;
  };
  control_inept: {
    total: number;
    processed: number;
    false_positives_strict: number;
    false_positives_sensitive: number;
    fpr_strict: number | null;
    fpr_sensitive: number | null;
  };
  by_priority: Record<string, number>;
  by_family: ReplayFamilyMetric[];
}

export interface ReplayItemRow {
  id: number;
  seq_no: number;
  session_id: string;
  dataset: string;
  actor_key: string;
  actor_display_name?: string | null;
  started_at: string;
  ended_at: string;
  duration_seconds: number;
  events: number;
  is_attack: boolean;
  scenario_name: string | null;
  family: string | null;
  status: ReplayItemStatus;
  replayed_at: string | null;
  priority: Priority | null;
  threshold_tier: ThresholdTier | null;
  score: SessionScoreSummary | null;
}

export interface ReplayRunDetailResponse extends ReplayRunHeader {
  mix_mode?: ReplayMixMode;
  metrics: ReplayMetrics;
  items: ReplayItemRow[];
  items_total: number;
  items_limit: number;
  items_offset: number;
  items_has_more: boolean;
}

export type ActorEntityType = "human" | "service" | "automation" | "admin" | "unknown";
export type ActorCriticality = "critical" | "high" | "normal" | "low";
export type ActorSensitivityMode = "inherit" | "strict_005" | "sensitive_01" | "custom";
export type ActorScope = "evaluated" | "with_incidents" | "configured" | "all";

export interface ActorBaseThresholds {
  lstm_thr_01: number | null;
  lstm_thr_005: number | null;
  markov_thr_01: number | null;
  markov_thr_005: number | null;
}

export interface ActorStats {
  sessions_total: number;
  scored_sessions: number;
  events_total: number;
  distinct_actor_keys: number;
  first_seen_at: string | null;
  last_seen_at: string | null;
  incidents_total: number;
  incidents_open: number;
  incidents_high: number;
  incidents_medium: number;
  incidents_low: number;
  incidents_false_positive: number;
  incidents_suppressed: number;
  r3_sessions: number;
  active_suppressions: number;
  lstm_mean_median: number | null;
  lstm_mean_max: number | null;
  markov_mean_median: number | null;
  markov_mean_max: number | null;
}

export interface ActorProfileFields {
  principal_key: string;
  display_name: string;
  custom_display_name: string | null;
  default_label: string;
  has_profile: boolean;
  entity_type: ActorEntityType;
  entity_type_inferred: boolean;
  criticality: ActorCriticality;
  owner_team: string | null;
  description: string | null;
  tags: string[];
  sensitivity_mode: ActorSensitivityMode;
  lstm_thr_override: number | null;
  markov_thr_override: number | null;
  tuning_reason: string | null;
  maintenance_until: string | null;
  maintenance_reason: string | null;
  maintenance_active: boolean;
  suggested_actor_pattern: string;
  created_at: string | null;
  updated_at: string | null;
  updated_by: string | null;
}

export interface ActorListItem extends ActorProfileFields {
  source: "discovered" | "manual" | "both";
  stats: ActorStats;
}

export interface ActorsListResponse {
  dataset: string;
  scope: ActorScope;
  total: number;
  limit: number;
  offset: number;
  summary: {
    total_all: number;
    evaluated: number;
    with_incidents: number;
    configured: number;
    in_maintenance: number;
  };
  base_thresholds: ActorBaseThresholds;
  items: ActorListItem[];
}

export interface ActorRecentIncident {
  id: number;
  session_id: string;
  actor_key: string;
  session_started_at: string | null;
  priority: Priority;
  priority_reason: string | null;
  priority_explanation: string | null;
  threshold_tier: ThresholdTier;
  signature_summary: string | null;
  status: IncidentStatus;
  suppressed_by_rule_id: number | null;
  analyst_note: string | null;
  created_at: string | null;
}

export interface ActorRecentSession {
  session_id: string;
  actor_key: string;
  started_at: string | null;
  ended_at: string | null;
  events: number;
  end_reason: string | null;
  scored: boolean;
  skipped_empty: boolean;
  lstm_mean: number | null;
  markov_mean: number | null;
  priority: Priority | null;
  threshold_tier: ThresholdTier | null;
  r1_alert: boolean;
  r2_alert: boolean;
  r3_alert: boolean;
  incident_id: number | null;
  incident_status: IncidentStatus | null;
}

export interface ActorDetailResponse extends ActorListItem {
  dataset: string;
  base_thresholds: ActorBaseThresholds;
  baseline: {
    sample_sessions_count: number;
    sample_events_count: number;
    error_events_count: number;
    read_only_ratio: number | null;
    top_tokens: Array<{ token: string; count: number; read_only_ratio: number | null }>;
    regions: Array<{ region: string; count: number }>;
    recent_actor_keys: string[];
  };
  recent_incidents: ActorRecentIncident[];
  recent_sessions: ActorRecentSession[];
  suppressions: SuppressionRuleItem[];
}

export type LlmProfile = "cloud-redacted" | "local-detailed";
export type LlmTriageLabel = "likely_benign" | "needs_review" | "likely_malicious";
export type LlmIncidentVerdict = "likely_true_positive" | "likely_false_positive" | "inconclusive";
export type LlmAlertQualityVerdict =
  | "mostly_false_positive"
  | "mixed_needs_review"
  | "likely_true_positive"
  | "no_incidents";
export type LlmPeriodKey = "post_cut" | "7d" | "30d" | "all";
export type LlmRiskLevel = "low" | "medium" | "high";

export interface LlmProfileOption {
  profile: LlmProfile;
  label: string;
  ready: boolean;
  reason: string | null;
  default_model: string | null;
  models: string[];
  base_url_host: string | null;
  is_external: boolean;
}

export interface LlmStatusInfo {
  enabled: boolean;
  ready: boolean;
  any_ready?: boolean;
  reason: string | null;
  profile: string;
  model: string | null;
  base_url_host: string | null;
  is_external: boolean;
  allow_external: boolean;
  has_api_key: boolean;
  timeout_s: number;
  profiles?: LlmProfileOption[];
}

export interface LlmIncidentStructured {
  triage_label: LlmTriageLabel;
  verdict?: LlmIncidentVerdict;
  verdict_rationale?: string;
  confidence: "low" | "medium" | "high";
  summary: string;
  why_triggered: string[];
  arguments_true_positive?: string[];
  arguments_false_positive?: string[];
  next_checks: string[];
  recommended_action: "acknowledge" | "investigate" | "false_positive_candidate" | "escalate";
}

export interface LlmIncidentAnalysisItem {
  id: number;
  incident_id: number;
  score_fingerprint: string;
  profile: LlmProfile;
  provider_model: string;
  triage_label: LlmTriageLabel;
  prompt_summary: Record<string, unknown>;
  structured: LlmIncidentStructured | null;
  response_text: string;
  created_at: string;
  created_by_username: string | null;
  cached: boolean;
}

export interface LlmIncidentAnalysesResponse {
  incident_id: number;
  items: LlmIncidentAnalysisItem[];
  llm: LlmStatusInfo;
}

export interface LlmSuppressionDraft {
  actor_pattern: string;
  token_signature: string;
  should_suppress: boolean;
  reason: string;
  expires_in_days: number;
  caution_note: string;
}

export interface LlmSuppressionDraftResponse {
  incident_id: number;
  profile: LlmProfile;
  provider_model: string;
  prompt_summary: Record<string, unknown>;
  draft: LlmSuppressionDraft;
  created_at: string;
}

export interface LlmReportStructured {
  headline: string;
  risk_level: LlmRiskLevel;
  alert_quality_verdict?: LlmAlertQualityVerdict;
  confidence?: "low" | "medium" | "high";
  verdict_rationale?: string;
  summary: string;
  key_findings: string[];
  recommendations: string[];
}

export interface LlmReportItem {
  id: number;
  report_type: "actor_summary" | "period_summary";
  target_key: string;
  data_fingerprint: string;
  profile: LlmProfile;
  provider_model: string;
  prompt_summary: Record<string, unknown>;
  structured: LlmReportStructured | null;
  response_text: string;
  created_at: string;
  created_by_username: string | null;
  cached: boolean;
}

export interface LlmReportsListResponse {
  report_type: "actor_summary" | "period_summary";
  target_key: string;
  items: LlmReportItem[];
  llm: LlmStatusInfo;
}

export type NotificationChannelType = "telegram" | "email" | "webhook";
export type AutoRefreshInterval = 0 | 15 | 30 | 60;

export interface NotificationChannelItem {
  id: number;
  name: string;
  channel_type: NotificationChannelType;
  enabled: boolean;
  min_priority: Priority;
  notify_on_suppressed: boolean;
  cooldown_minutes: number;
  max_per_hour: number;
  config: Record<string, unknown>;
  has_secret: boolean;
  secret_source: "env" | "inline" | "none";
  secret_ref: string | null;
  secret_hint: string | null;
  created_at: string | null;
  updated_at: string | null;
}

export interface NotificationDeliveryItem {
  id: number;
  channel_id: number;
  channel_name: string;
  channel_type: NotificationChannelType;
  incident_id: number | null;
  event_type: "incident_created" | "incident_escalated" | "test";
  status: "sent" | "failed" | "skipped";
  http_status: number | null;
  error_message: string | null;
  created_at: string | null;
}

export interface AppOperationalSettings {
  ui_auto_refresh_seconds: AutoRefreshInterval;
  default_incident_mode: IncidentMode;
  default_llm_profile: LlmProfile | null;
  default_llm_model: string | null;
}

export interface PublicUserItem {
  id: number;
  username: string;
  role: string;
  is_active: boolean;
  created_at: string | null;
  disabled_at: string | null;
  active_sessions: number;
}

export interface SyncAttemptBrief {
  status: string | null;
  mode: string;
  reason: string | null;
  error: string | null;
  trigger: string | null;
  started_at: string | null;
  finished_at: string | null;
  import?: Record<string, unknown> | null;
}

export interface SyncPipelineStatus {
  last: SyncAttemptBrief | null;
  last_ok: SyncAttemptBrief | null;
  last_fast_ok: SyncAttemptBrief | null;
  last_ops_ok: string | null;
}

export interface SettingsResponse {
  settings: AppOperationalSettings;
  channels: NotificationChannelItem[];
  deliveries: NotificationDeliveryItem[];
  users: PublicUserItem[];
  worker: HealthResponse;
  sync: SyncPipelineStatus | null;
  llm: LlmStatusInfo;
  allowed_env_prefixes: string[];
}

export interface NavCountsResponse {
  active_high: number;
  active_medium: number;
  active_total: number;
  worker_ready: boolean;
  worker_heartbeat: string | null;
  allowed_env_prefixes: string[];
}

export interface ChannelTestResponse {
  delivery_id: number;
  channel_id: number;
  channel_name: string;
  channel_type: NotificationChannelType;
  status: "sent" | "failed" | "skipped";
  http_status: number | null;
  error_message: string | null;
  created_at: string;
}

export interface LlmTestResponse {
  ok: boolean;
  profile: string;
  model: string;
  base_url_host: string | null;
  latency_ms: number;
}
