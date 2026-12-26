import type {
  ActorCriticality,
  ActorDetailResponse,
  ActorEntityType,
  ActorProfileFields,
  ActorScope,
  ActorSensitivityMode,
  ActorsListResponse,
  AppOperationalSettings,
  AuthSessionResponse,
  ChannelTestResponse,
  EventDetail,
  EventsListResponse,
  HealthResponse,
  IncidentDetailResponse,
  IncidentMode,
  IncidentsListResponse,
  LlmIncidentAnalysesResponse,
  LlmIncidentAnalysisItem,
  LlmPeriodKey,
  LlmProfile,
  LlmReportItem,
  LlmReportsListResponse,
  LlmSuppressionDraftResponse,
  LlmTestResponse,
  NavCountsResponse,
  NotificationChannelItem,
  NotificationChannelType,
  NotificationDeliveryItem,
  Priority,
  ReplayMixMode,
  ReplayRunDetailResponse,
  ReplayRunsListResponse,
  ReplaySourcesResponse,
  SessionDetailResponse,
  SessionsListResponse,
  SettingsResponse,
  StatusResponse,
  SuppressionRuleItem,
  SuppressionsListResponse,
} from "./types";

export class ApiError extends Error {
  status: number;
  detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(fn: (() => void) | null): void {
  unauthorizedHandler = fn;
}

function buildQuery(params: Record<string, string | number | boolean | null | undefined | string[]>): string {
  const qs = new URLSearchParams();
  for (const [key, val] of Object.entries(params)) {
    if (val === undefined || val === null || val === "") {
      continue;
    }
    if (Array.isArray(val)) {
      if (val.length === 0) continue;
      for (const item of val) {
        if (item !== "") qs.append(key, item);
      }
    } else {
      qs.set(key, String(val));
    }
  }
  const encoded = qs.toString();
  return encoded ? `?${encoded}` : "";
}

async function requestJson<T>(
  path: string,
  options: {
    method?: "GET" | "POST" | "PATCH" | "PUT" | "DELETE";
    body?: unknown;
    signal?: AbortSignal;
    suppressAuthRedirect?: boolean;
  } = {},
): Promise<T> {
  const method = options.method ?? "GET";
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (method !== "GET") {
    headers["X-Requested-With"] = "XMLHttpRequest";
  }
  let payload: string | undefined;
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(options.body);
  }

  let res: Response;
  try {
    res = await fetch(path, {
      method,
      headers,
      body: payload,
      credentials: "same-origin",
      signal: options.signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw err;
    }
    throw new ApiError(0, "Не удалось связаться с сервером API. Проверьте, запущен ли FastAPI на 127.0.0.1.");
  }

  let parsed: unknown = null;
  const contentType = res.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    try {
      parsed = await res.json();
    } catch {
      parsed = null;
    }
  }

  if (!res.ok) {
    let detail = `Ошибка сервера (${res.status})`;
    if (parsed && typeof parsed === "object" && "detail" in parsed) {
      const rawDetail = (parsed as { detail: unknown }).detail;
      if (typeof rawDetail === "string") {
        detail = rawDetail;
      } else if (Array.isArray(rawDetail) && rawDetail.length > 0) {
        const first = rawDetail[0] as { msg?: string };
        detail = first?.msg ? `Ошибка валидации: ${first.msg}` : detail;
      }
    }
    if (res.status === 401 && !options.suppressAuthRedirect && unauthorizedHandler) {
      unauthorizedHandler();
    }
    throw new ApiError(res.status, detail);
  }

  return parsed as T;
}

export const api = {
  getHealth(signal?: AbortSignal): Promise<HealthResponse> {
    return requestJson<HealthResponse>("/api/health", { signal, suppressAuthRedirect: true });
  },

  getMe(signal?: AbortSignal): Promise<AuthSessionResponse> {
    return requestJson<AuthSessionResponse>("/api/auth/me", { signal, suppressAuthRedirect: true });
  },

  login(username: string, password: string): Promise<AuthSessionResponse> {
    return requestJson<AuthSessionResponse>("/api/auth/login", {
      method: "POST",
      body: { username, password },
      suppressAuthRedirect: true,
    });
  },

  logout(): Promise<{ status: string }> {
    return requestJson<{ status: string }>("/api/auth/logout", {
      method: "POST",
      suppressAuthRedirect: true,
    });
  },

  getStatus(signal?: AbortSignal): Promise<StatusResponse> {
    return requestJson<StatusResponse>("/api/status", { signal });
  },

  listEvents(
    params: {
      dataset?: string;
      from_time?: string;
      to_time?: string;
      actor?: string;
      token?: string;
      aws_region?: string;
      has_error?: boolean;
      read_only?: boolean;
      session_id?: string;
      limit?: number;
      cursor?: string;
    },
    signal?: AbortSignal,
  ): Promise<EventsListResponse> {
    return requestJson<EventsListResponse>(`/api/events${buildQuery(params)}`, { signal });
  },

  getEvent(dataset: string, eventId: string, signal?: AbortSignal): Promise<EventDetail> {
    return requestJson<EventDetail>(
      `/api/events/${encodeURIComponent(dataset)}/${encodeURIComponent(eventId)}`,
      { signal },
    );
  },

  listSessions(
    params: {
      dataset?: string;
      actor?: string;
      from_time?: string;
      to_time?: string;
      end_reason?: string;
      priority?: string;
      threshold_tier?: string;
      r3_alert?: boolean;
      r3_only?: boolean;
      scored_only?: boolean;
      has_incident?: boolean;
      limit?: number;
      cursor?: string;
    },
    signal?: AbortSignal,
  ): Promise<SessionsListResponse> {
    return requestJson<SessionsListResponse>(`/api/sessions${buildQuery(params)}`, { signal });
  },

  getSession(sessionId: string, eventsLimit = 500, signal?: AbortSignal): Promise<SessionDetailResponse> {
    return requestJson<SessionDetailResponse>(
      `/api/sessions/${encodeURIComponent(sessionId)}${buildQuery({ events_limit: eventsLimit })}`,
      { signal },
    );
  },

  listIncidents(
    params: {
      dataset?: string;
      mode?: IncidentMode;
      priority?: string[];
      status?: string[];
      actor?: string;
      from_time?: string;
      to_time?: string;
      grouped?: boolean;
      limit?: number;
      offset?: number;
    },
    signal?: AbortSignal,
  ): Promise<IncidentsListResponse> {
    return requestJson<IncidentsListResponse>(`/api/incidents${buildQuery(params)}`, { signal });
  },

  getIncident(incidentId: number, signal?: AbortSignal): Promise<IncidentDetailResponse> {
    return requestJson<IncidentDetailResponse>(`/api/incidents/${incidentId}`, { signal });
  },

  patchIncident(
    incidentId: number,
    body: { status?: "open" | "acknowledged" | "resolved" | "false_positive"; analyst_note?: string | null },
  ): Promise<IncidentDetailResponse> {
    return requestJson<IncidentDetailResponse>(`/api/incidents/${incidentId}`, {
      method: "PATCH",
      body,
    });
  },

  listSuppressions(activeOnly = false, signal?: AbortSignal): Promise<SuppressionsListResponse> {
    return requestJson<SuppressionsListResponse>(
      `/api/suppressions${buildQuery({ active_only: activeOnly || undefined })}`,
      { signal },
    );
  },

  createSuppression(body: {
    actor_pattern: string;
    token_signature: string;
    reason: string;
    expires_in_days?: number;
    apply_to_open?: boolean;
  }): Promise<SuppressionRuleItem & { suppressed_existing: number }> {
    return requestJson<SuppressionRuleItem & { suppressed_existing: number }>("/api/suppressions", {
      method: "POST",
      body,
    });
  },

  deactivateSuppression(ruleId: number): Promise<SuppressionRuleItem> {
    return requestJson<SuppressionRuleItem>(`/api/suppressions/${ruleId}`, {
      method: "DELETE",
    });
  },

  getReplaySources(signal?: AbortSignal): Promise<ReplaySourcesResponse> {
    return requestJson<ReplaySourcesResponse>("/api/replay/sources", { signal });
  },

  listReplayRuns(limit = 30, offset = 0, signal?: AbortSignal): Promise<ReplayRunsListResponse> {
    return requestJson<ReplayRunsListResponse>(
      `/api/replay/runs${buildQuery({ limit, offset })}`,
      { signal },
    );
  },

  createReplayRun(body: {
    source_batch: string;
    name?: string;
    include_background: boolean;
    background_limit: number;
    speed: number;
    mix_mode: ReplayMixMode;
    families?: string[];
    auto_start: boolean;
  }): Promise<ReplayRunDetailResponse> {
    return requestJson<ReplayRunDetailResponse>("/api/replay/runs", {
      method: "POST",
      body,
    });
  },

  getReplayRun(
    runId: number,
    params: {
      item_status?: "all" | "pending" | "scored" | "skipped";
      only_alerts?: boolean;
      limit?: number;
      offset?: number;
    } = {},
    signal?: AbortSignal,
  ): Promise<ReplayRunDetailResponse> {
    return requestJson<ReplayRunDetailResponse>(
      `/api/replay/runs/${runId}${buildQuery(params)}`,
      { signal },
    );
  },

  pauseReplayRun(runId: number): Promise<ReplayRunDetailResponse> {
    return requestJson<ReplayRunDetailResponse>(`/api/replay/runs/${runId}/pause`, { method: "POST" });
  },

  resumeReplayRun(runId: number, speed?: number): Promise<ReplayRunDetailResponse> {
    return requestJson<ReplayRunDetailResponse>(`/api/replay/runs/${runId}/resume`, {
      method: "POST",
      body: speed !== undefined ? { speed } : undefined,
    });
  },

  stepReplayRun(runId: number, count = 1): Promise<ReplayRunDetailResponse> {
    return requestJson<ReplayRunDetailResponse>(`/api/replay/runs/${runId}/step`, {
      method: "POST",
      body: { count },
    });
  },

  stopReplayRun(runId: number): Promise<ReplayRunDetailResponse> {
    return requestJson<ReplayRunDetailResponse>(`/api/replay/runs/${runId}/stop`, { method: "POST" });
  },

  deleteReplayRun(runId: number): Promise<{ deleted: boolean; id: number }> {
    return requestJson<{ deleted: boolean; id: number }>(`/api/replay/runs/${runId}`, {
      method: "DELETE",
    });
  },

  listActors(
    params: {
      dataset?: string;
      search?: string;
      scope?: ActorScope;
      entity_type?: ActorEntityType;
      criticality?: ActorCriticality;
      sensitivity_mode?: ActorSensitivityMode;
      limit?: number;
      offset?: number;
    } = {},
    signal?: AbortSignal,
  ): Promise<ActorsListResponse> {
    return requestJson<ActorsListResponse>(`/api/actors${buildQuery(params)}`, { signal });
  },

  getActorDetail(
    principalKey: string,
    params: { dataset?: string; sessions_limit?: number; incidents_limit?: number } = {},
    signal?: AbortSignal,
  ): Promise<ActorDetailResponse> {
    return requestJson<ActorDetailResponse>(
      `/api/actors/detail${buildQuery({ principal_key: principalKey, ...params })}`,
      { signal },
    );
  },

  createActorProfile(body: {
    principal_key: string;
    display_name?: string | null;
    entity_type?: ActorEntityType;
    criticality?: ActorCriticality;
    owner_team?: string | null;
    description?: string | null;
    tags?: string[];
    sensitivity_mode?: ActorSensitivityMode;
    lstm_thr_override?: number | null;
    markov_thr_override?: number | null;
    tuning_reason?: string | null;
    maintenance_until?: string | null;
    maintenance_reason?: string | null;
  }): Promise<ActorProfileFields> {
    return requestJson<ActorProfileFields>("/api/actors", {
      method: "POST",
      body,
    });
  },

  patchActorProfile(body: {
    principal_key: string;
    display_name?: string | null;
    entity_type?: ActorEntityType;
    criticality?: ActorCriticality;
    owner_team?: string | null;
    description?: string | null;
    tags?: string[];
    sensitivity_mode?: ActorSensitivityMode;
    lstm_thr_override?: number | null;
    markov_thr_override?: number | null;
    tuning_reason?: string | null;
    maintenance_until?: string | null;
    maintenance_reason?: string | null;
  }): Promise<ActorProfileFields> {
    return requestJson<ActorProfileFields>("/api/actors/profile", {
      method: "PATCH",
      body,
    });
  },

  deleteActorProfile(principalKey: string): Promise<{ deleted: boolean; principal_key: string }> {
    return requestJson<{ deleted: boolean; principal_key: string }>(
      `/api/actors/profile${buildQuery({ principal_key: principalKey })}`,
      { method: "DELETE" },
    );
  },

  listIncidentLlmAnalyses(incidentId: number, signal?: AbortSignal): Promise<LlmIncidentAnalysesResponse> {
    return requestJson<LlmIncidentAnalysesResponse>(`/api/incidents/${incidentId}/llm-analyses`, { signal });
  },

  analyzeIncidentLlm(
    incidentId: number,
    options: { force?: boolean; profile?: LlmProfile; model?: string } = {},
  ): Promise<LlmIncidentAnalysisItem> {
    return requestJson<LlmIncidentAnalysisItem>(`/api/incidents/${incidentId}/llm-analyze`, {
      method: "POST",
      body: {
        force: Boolean(options.force),
        ...(options.profile ? { profile: options.profile } : {}),
        ...(options.model ? { model: options.model } : {}),
      },
    });
  },

  draftIncidentSuppressionLlm(
    incidentId: number,
    options: { profile?: LlmProfile; model?: string } = {},
  ): Promise<LlmSuppressionDraftResponse> {
    const body =
      options.profile || options.model
        ? {
            ...(options.profile ? { profile: options.profile } : {}),
            ...(options.model ? { model: options.model } : {}),
          }
        : undefined;
    return requestJson<LlmSuppressionDraftResponse>(`/api/incidents/${incidentId}/llm-draft-suppression`, {
      method: "POST",
      body,
    });
  },

  listActorLlmSummaries(principalKey: string, signal?: AbortSignal): Promise<LlmReportsListResponse> {
    return requestJson<LlmReportsListResponse>(
      `/api/actors/llm-summary${buildQuery({ principal_key: principalKey })}`,
      { signal },
    );
  },

  createActorLlmSummary(
    principalKey: string,
    dataset = "own",
    options: { force?: boolean; profile?: LlmProfile; model?: string } = {},
  ): Promise<LlmReportItem> {
    return requestJson<LlmReportItem>("/api/actors/llm-summary", {
      method: "POST",
      body: {
        principal_key: principalKey,
        dataset,
        force: Boolean(options.force),
        ...(options.profile ? { profile: options.profile } : {}),
        ...(options.model ? { model: options.model } : {}),
      },
    });
  },

  listPeriodLlmSummaries(
    period: LlmPeriodKey = "post_cut",
    dataset = "own",
    signal?: AbortSignal,
  ): Promise<LlmReportsListResponse> {
    return requestJson<LlmReportsListResponse>(
      `/api/status/llm-summary${buildQuery({ period, dataset })}`,
      { signal },
    );
  },

  createPeriodLlmSummary(
    period: LlmPeriodKey = "post_cut",
    dataset = "own",
    options: { force?: boolean; profile?: LlmProfile; model?: string } = {},
  ): Promise<LlmReportItem> {
    return requestJson<LlmReportItem>("/api/status/llm-summary", {
      method: "POST",
      body: {
        period,
        dataset,
        force: Boolean(options.force),
        ...(options.profile ? { profile: options.profile } : {}),
        ...(options.model ? { model: options.model } : {}),
      },
    });
  },

  logoutAll(): Promise<{ status: string; revoked_sessions: number }> {
    return requestJson<{ status: string; revoked_sessions: number }>("/api/auth/logout-all", {
      method: "POST",
    });
  },

  getNavCounts(signal?: AbortSignal): Promise<NavCountsResponse> {
    return requestJson<NavCountsResponse>("/api/nav-counts", { signal });
  },

  getSettings(signal?: AbortSignal): Promise<SettingsResponse> {
    return requestJson<SettingsResponse>("/api/settings", { signal });
  },

  patchSettings(body: Partial<AppOperationalSettings>): Promise<{ settings: AppOperationalSettings }> {
    return requestJson<{ settings: AppOperationalSettings }>("/api/settings", {
      method: "PATCH",
      body,
    });
  },

  createNotificationChannel(body: {
    name: string;
    channel_type: NotificationChannelType;
    enabled: boolean;
    min_priority: Priority;
    notify_on_suppressed: boolean;
    cooldown_minutes: number;
    max_per_hour: number;
    config: Record<string, unknown>;
    secret_ref?: string | null;
    secret_value?: string | null;
  }): Promise<NotificationChannelItem> {
    return requestJson<NotificationChannelItem>("/api/notifications/channels", {
      method: "POST",
      body,
    });
  },

  patchNotificationChannel(
    channelId: number,
    body: {
      name?: string;
      enabled?: boolean;
      min_priority?: Priority;
      notify_on_suppressed?: boolean;
      cooldown_minutes?: number;
      max_per_hour?: number;
      config?: Record<string, unknown>;
      secret_ref?: string | null;
      secret_value?: string | null;
      clear_secret?: boolean;
    },
  ): Promise<NotificationChannelItem> {
    return requestJson<NotificationChannelItem>(`/api/notifications/channels/${channelId}`, {
      method: "PATCH",
      body,
    });
  },

  deleteNotificationChannel(channelId: number): Promise<{ deleted: boolean; id: number }> {
    return requestJson<{ deleted: boolean; id: number }>(`/api/notifications/channels/${channelId}`, {
      method: "DELETE",
    });
  },

  testNotificationChannel(channelId: number): Promise<ChannelTestResponse> {
    return requestJson<ChannelTestResponse>(`/api/notifications/channels/${channelId}/test`, {
      method: "POST",
    });
  },

  listNotificationDeliveries(
    params: { channel_id?: number; limit?: number } = {},
    signal?: AbortSignal,
  ): Promise<{ items: NotificationDeliveryItem[] }> {
    return requestJson<{ items: NotificationDeliveryItem[] }>(
      `/api/notifications/deliveries${buildQuery(params)}`,
      { signal },
    );
  },

  testLlm(options: { profile?: LlmProfile; model?: string } = {}): Promise<LlmTestResponse> {
    return requestJson<LlmTestResponse>("/api/llm/test", {
      method: "POST",
      body: {
        ...(options.profile ? { profile: options.profile } : {}),
        ...(options.model ? { model: options.model } : {}),
      },
    });
  },
};
