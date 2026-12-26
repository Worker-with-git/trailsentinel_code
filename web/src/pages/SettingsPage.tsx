import { useCallback, useEffect, useState } from "react";
import {
  Bell,
  Bot,
  CheckCircle2,
  LogOut,
  Mail,
  Pencil,
  Plus,
  RefreshCw,
  Save,
  Send,
  ShieldCheck,
  Trash2,
  Webhook,
} from "lucide-react";
import { ApiError, api } from "../api/client";
import type {
  AutoRefreshInterval,
  IncidentMode,
  LlmProfile,
  NotificationChannelItem,
  NotificationChannelType,
  Priority,
  SettingsResponse,
} from "../api/types";
import { useAuth } from "../context/AuthContext";
import { usePreferences } from "../context/PreferencesContext";
import { formatDateTime } from "../utils/format";
import { DialogModal } from "../components/DialogModal";
import { LlmProfileBadge } from "../components/LlmBlocks";
import { EmptyState, ErrorBanner, LoadingBlock } from "../components/StateBlocks";

const CHANNEL_TYPE_LABELS: Record<NotificationChannelType, string> = {
  telegram: "Telegram Bot",
  email: "Email (SMTP)",
  webhook: "Webhook (HTTPS)",
};

const DELIVERY_STATUS_BADGE: Record<string, { label: string; cls: string }> = {
  sent: { label: "Отправлено", cls: "badge--ok" },
  failed: { label: "Ошибка", cls: "badge--danger" },
  skipped: { label: "Пропущено", cls: "badge--warn" },
};

const EVENT_TYPE_RU: Record<string, string> = {
  incident_created: "Новый инцидент",
  incident_escalated: "Эскалация",
  test: "Тест",
};

interface ChannelFormState {
  id: number | null;
  name: string;
  channel_type: NotificationChannelType;
  enabled: boolean;
  min_priority: Priority;
  notify_on_suppressed: boolean;
  cooldown_minutes: number;
  max_per_hour: number;
  chat_id: string;
  smtp_host: string;
  smtp_port: number;
  use_tls: boolean;
  use_ssl: boolean;
  smtp_user: string;
  from_addr: string;
  to_addrs: string;
  url: string;
  redacted: boolean;
  secretMode: "keep" | "env" | "inline" | "clear";
  secret_ref: string;
  secret_value: string;
}

function emptyChannelForm(): ChannelFormState {
  return {
    id: null,
    name: "",
    channel_type: "telegram",
    enabled: true,
    min_priority: "high",
    notify_on_suppressed: false,
    cooldown_minutes: 5,
    max_per_hour: 20,
    chat_id: "",
    smtp_host: "",
    smtp_port: 587,
    use_tls: true,
    use_ssl: false,
    smtp_user: "",
    from_addr: "",
    to_addrs: "",
    url: "",
    redacted: true,
    secretMode: "env",
    secret_ref: "env:ALERT_TELEGRAM_BOT_TOKEN",
    secret_value: "",
  };
}

function channelToForm(ch: NotificationChannelItem): ChannelFormState {
  const cfg = ch.config || {};
  const toRaw = Array.isArray(cfg.to_addrs) ? cfg.to_addrs.join(", ") : String(cfg.to_addrs ?? "");
  return {
    id: ch.id,
    name: ch.name,
    channel_type: ch.channel_type,
    enabled: ch.enabled,
    min_priority: ch.min_priority,
    notify_on_suppressed: ch.notify_on_suppressed,
    cooldown_minutes: ch.cooldown_minutes,
    max_per_hour: ch.max_per_hour,
    chat_id: String(cfg.chat_id ?? ""),
    smtp_host: String(cfg.smtp_host ?? ""),
    smtp_port: Number(cfg.smtp_port ?? 587) || 587,
    use_tls: Boolean(cfg.use_tls ?? true),
    use_ssl: Boolean(cfg.use_ssl ?? false),
    smtp_user: String(cfg.smtp_user ?? ""),
    from_addr: String(cfg.from_addr ?? ""),
    to_addrs: toRaw,
    url: String(cfg.url ?? ""),
    redacted: Boolean(cfg.redacted ?? true),
    secretMode: "keep",
    secret_ref: ch.secret_ref ?? "",
    secret_value: "",
  };
}

export function SettingsPage() {
  const { session, logoutAll } = useAuth();
  const { timeZone, setAutoRefreshSeconds } = usePreferences();

  const [data, setData] = useState<SettingsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ kind: "success" | "danger"; text: string } | null>(null);

  const [uiRefresh, setUiRefresh] = useState<AutoRefreshInterval>(30);
  const [defaultMode, setDefaultMode] = useState<IncidentMode>("strict");
  const [savingSettings, setSavingSettings] = useState(false);

  const [modalOpen, setModalOpen] = useState(false);
  const [form, setForm] = useState<ChannelFormState>(emptyChannelForm);
  const [savingChannel, setSavingChannel] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const [deleteTarget, setDeleteTarget] = useState<NotificationChannelItem | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [testingChannelId, setTestingChannelId] = useState<number | null>(null);

  const [llmProfile, setLlmProfile] = useState<LlmProfile>("cloud-redacted");
  const [testingLlm, setTestingLlm] = useState(false);
  const [llmTestResult, setLlmTestResult] = useState<string | null>(null);

  const [logoutAllOpen, setLogoutAllOpen] = useState(false);
  const [loggingOutAll, setLoggingOutAll] = useState(false);

  const load = useCallback(async (signal?: AbortSignal) => {
    setError(null);
    try {
      const res = await api.getSettings(signal);
      setData(res);
      setUiRefresh(res.settings.ui_auto_refresh_seconds);
      setDefaultMode(res.settings.default_incident_mode);
      if (res.llm.profile === "local-detailed") {
        setLlmProfile("local-detailed");
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      setError(err instanceof ApiError ? err.detail : "Не удалось загрузить настройки.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const ac = new AbortController();
    void load(ac.signal);
    return () => ac.abort();
  }, [load]);

  const handleSaveSettings = async () => {
    setSavingSettings(true);
    setBanner(null);
    try {
      const res = await api.patchSettings({
        ui_auto_refresh_seconds: uiRefresh,
        default_incident_mode: defaultMode,
      });
      setAutoRefreshSeconds(res.settings.ui_auto_refresh_seconds);
      setData((prev) => (prev ? { ...prev, settings: res.settings } : prev));
      setBanner({ kind: "success", text: "Операционные настройки сохранены." });
    } catch (err) {
      setBanner({
        kind: "danger",
        text: err instanceof ApiError ? err.detail : "Не удалось сохранить настройки.",
      });
    } finally {
      setSavingSettings(false);
    }
  };

  const openCreateModal = () => {
    setForm(emptyChannelForm());
    setFormError(null);
    setModalOpen(true);
  };

  const openEditModal = (ch: NotificationChannelItem) => {
    setForm(channelToForm(ch));
    setFormError(null);
    setModalOpen(true);
  };

  const buildConfigFromForm = (): Record<string, unknown> => {
    if (form.channel_type === "telegram") {
      return { chat_id: form.chat_id.trim(), disable_web_page_preview: true };
    }
    if (form.channel_type === "email") {
      return {
        smtp_host: form.smtp_host.trim(),
        smtp_port: Number(form.smtp_port) || 587,
        use_tls: form.use_tls,
        use_ssl: form.use_ssl,
        smtp_user: form.smtp_user.trim() || null,
        from_addr: form.from_addr.trim(),
        to_addrs: form.to_addrs
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
      };
    }
    return { url: form.url.trim(), redacted: form.redacted };
  };

  const handleSaveChannel = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setSavingChannel(true);
    try {
      const cfg = buildConfigFromForm();
      if (form.id === null) {
        await api.createNotificationChannel({
          name: form.name.trim(),
          channel_type: form.channel_type,
          enabled: form.enabled,
          min_priority: form.min_priority,
          notify_on_suppressed: form.notify_on_suppressed,
          cooldown_minutes: Number(form.cooldown_minutes) || 0,
          max_per_hour: Number(form.max_per_hour) || 20,
          config: cfg,
          secret_ref: form.secretMode === "env" ? form.secret_ref.trim() || null : null,
          secret_value: form.secretMode === "inline" ? form.secret_value.trim() || null : null,
        });
        setBanner({ kind: "success", text: `Канал «${form.name.trim()}» создан.` });
      } else {
        await api.patchNotificationChannel(form.id, {
          name: form.name.trim(),
          enabled: form.enabled,
          min_priority: form.min_priority,
          notify_on_suppressed: form.notify_on_suppressed,
          cooldown_minutes: Number(form.cooldown_minutes) || 0,
          max_per_hour: Number(form.max_per_hour) || 20,
          config: cfg,
          ...(form.secretMode === "env" ? { secret_ref: form.secret_ref.trim() } : {}),
          ...(form.secretMode === "inline" && form.secret_value.trim()
            ? { secret_value: form.secret_value.trim() }
            : {}),
          ...(form.secretMode === "clear" ? { clear_secret: true } : {}),
        });
        setBanner({ kind: "success", text: `Канал «${form.name.trim()}» обновлён.` });
      }
      setModalOpen(false);
      await load();
    } catch (err) {
      setFormError(err instanceof ApiError ? err.detail : "Ошибка сохранения канала.");
    } finally {
      setSavingChannel(false);
    }
  };

  const handleToggleEnabled = async (ch: NotificationChannelItem) => {
    setBanner(null);
    try {
      await api.patchNotificationChannel(ch.id, { enabled: !ch.enabled });
      await load();
    } catch (err) {
      setBanner({
        kind: "danger",
        text: err instanceof ApiError ? err.detail : "Не удалось переключить канал.",
      });
    }
  };

  const handleTestChannel = async (ch: NotificationChannelItem) => {
    setTestingChannelId(ch.id);
    setBanner(null);
    try {
      const res = await api.testNotificationChannel(ch.id);
      if (res.status === "sent") {
        setBanner({ kind: "success", text: `Тест в «${ch.name}» успешно доставлен.` });
      } else {
        setBanner({
          kind: "danger",
          text: `Тест в «${ch.name}» не доставлен: ${res.error_message ?? res.status}`,
        });
      }
      await load();
    } catch (err) {
      setBanner({
        kind: "danger",
        text: err instanceof ApiError ? err.detail : "Ошибка тестовой отправки.",
      });
    } finally {
      setTestingChannelId(null);
    }
  };

  const handleDeleteChannel = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api.deleteNotificationChannel(deleteTarget.id);
      setBanner({ kind: "success", text: `Канал «${deleteTarget.name}» удалён.` });
      setDeleteTarget(null);
      await load();
    } catch (err) {
      setBanner({
        kind: "danger",
        text: err instanceof ApiError ? err.detail : "Не удалось удалить канал.",
      });
    } finally {
      setDeleting(false);
    }
  };

  const handleTestLlm = async () => {
    setTestingLlm(true);
    setLlmTestResult(null);
    try {
      const res = await api.testLlm({ profile: llmProfile });
      setLlmTestResult(
        `OK · ${res.model} (${res.profile}) · ${res.base_url_host ?? "—"} · ${res.latency_ms} мс`,
      );
    } catch (err) {
      setLlmTestResult(
        `Ошибка: ${err instanceof ApiError ? err.detail : "не удалось проверить связь с LLM"}`,
      );
    } finally {
      setTestingLlm(false);
    }
  };

  const handleLogoutAll = async () => {
    setLoggingOutAll(true);
    try {
      await logoutAll();
    } finally {
      setLoggingOutAll(false);
      setLogoutAllOpen(false);
    }
  };

  if (loading && !data) return <LoadingBlock text="Загрузка настроек и каналов оповещений…" />;
  if (error && !data) return <ErrorBanner message={error} onRetry={() => void load()} />;
  if (!data) return null;

  return (
    <div className="stack-md">
      <div className="page-head">
        <div>
          <h1 className="page-head__title">Настройки и оповещения</h1>
          <p className="page-head__desc">
            Каналы уведомлений (Telegram, Email SMTP, Webhook), состояние конвейера сбора, автообновление,
            диагностика LLM и управление сессиями.
          </p>
        </div>
        <button type="button" className="btn btn--sm" onClick={() => void load()}>
          <RefreshCw size={13} aria-hidden="true" />
          Обновить
        </button>
      </div>

      {banner && (
        <div
          className={`banner ${banner.kind === "success" ? "banner--success" : "banner--danger"}`}
          role="status"
        >
          <div className="banner__text">{banner.text}</div>
        </div>
      )}

      <section className="card">
        <div className="card__header">
          <div className="row" style={{ gap: "8px" }}>
            <Bell size={16} aria-hidden="true" style={{ color: "var(--accent)" }} />
            <div>
              <h2 className="card__title">Каналы оповещений</h2>
              <p className="card__subtitle">
                Отправляются фоновым worker при новом инциденте или эскалации приоритета. Секреты поддерживают
                ссылку <code>env:VAR_NAME</code> (рекомендуется) или write-only ввод.
              </p>
            </div>
          </div>
          <button type="button" className="btn btn--sm btn--primary" onClick={openCreateModal}>
            <Plus size={14} aria-hidden="true" />
            Добавить канал
          </button>
        </div>
        <div className="card__body">
          {data.channels.length === 0 ? (
            <EmptyState
              title="Каналы оповещений не настроены"
              description="Добавьте Telegram, Email (SMTP) или HTTPS Webhook для получения тревог высокого приоритета."
            />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Канал</th>
                    <th>Тип</th>
                    <th>Фильтр</th>
                    <th>Секрет</th>
                    <th>Статус</th>
                    <th style={{ textAlign: "right" }}>Действия</th>
                  </tr>
                </thead>
                <tbody>
                  {data.channels.map((ch) => (
                    <tr key={ch.id}>
                      <td>
                        <div style={{ fontWeight: 600 }}>{ch.name}</div>
                        <div className="mono" style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
                          {ch.channel_type === "telegram"
                            ? `chat_id: ${String(ch.config.chat_id ?? "—")}`
                            : ch.channel_type === "email"
                              ? `${String(ch.config.smtp_host ?? "—")}:${String(ch.config.smtp_port ?? 587)}`
                              : String(ch.config.url ?? "—")}
                        </div>
                      </td>
                      <td>
                        <span className="badge badge--neutral">
                          {ch.channel_type === "email" ? (
                            <Mail size={11} aria-hidden="true" />
                          ) : ch.channel_type === "webhook" ? (
                            <Webhook size={11} aria-hidden="true" />
                          ) : (
                            <Send size={11} aria-hidden="true" />
                          )}
                          {CHANNEL_TYPE_LABELS[ch.channel_type]}
                        </span>
                      </td>
                      <td style={{ fontSize: "var(--text-xs)" }}>
                        ≥ <strong>{ch.min_priority}</strong> · пауза {ch.cooldown_minutes}м · ≤{ch.max_per_hour}/ч
                      </td>
                      <td className="mono" style={{ fontSize: "var(--text-xs)" }}>
                        {ch.secret_source === "env"
                          ? ch.secret_ref
                          : ch.secret_source === "inline"
                            ? `введён (${ch.secret_hint ?? "••••"})`
                            : "не задан"}
                      </td>
                      <td>
                        <button
                          type="button"
                          className={`badge ${ch.enabled ? "badge--ok" : "badge--neutral"}`}
                          style={{ cursor: "pointer" }}
                          onClick={() => void handleToggleEnabled(ch)}
                        >
                          {ch.enabled ? "Включён" : "Выключен"}
                        </button>
                      </td>
                      <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                        <div className="row" style={{ justifyContent: "flex-end", gap: "6px" }}>
                          <button
                            type="button"
                            className="btn btn--sm"
                            disabled={testingChannelId === ch.id}
                            onClick={() => void handleTestChannel(ch)}
                          >
                            <Send size={12} aria-hidden="true" />
                            {testingChannelId === ch.id ? "Отправка…" : "Тест"}
                          </button>
                          <button
                            type="button"
                            className="btn btn--sm btn--ghost"
                            onClick={() => openEditModal(ch)}
                            aria-label={`Редактировать канал ${ch.name}`}
                          >
                            <Pencil size={13} aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            className="btn btn--sm btn--ghost"
                            onClick={() => setDeleteTarget(ch)}
                            aria-label={`Удалить канал ${ch.name}`}
                          >
                            <Trash2 size={13} aria-hidden="true" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div style={{ marginBlockStart: "16px" }}>
            <div className="field__label" style={{ marginBlockEnd: "8px" }}>
              Последние доставки оповещений ({data.deliveries.length})
            </div>
            {data.deliveries.length === 0 ? (
              <div style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
                Записей о доставке пока нет. Нажмите «Тест» у любого канала для проверки.
              </div>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Время</th>
                      <th>Канал</th>
                      <th>Событие</th>
                      <th>Статус</th>
                      <th>Детали</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.deliveries.slice(0, 15).map((d) => {
                      const badge = DELIVERY_STATUS_BADGE[d.status] ?? { label: d.status, cls: "badge--neutral" };
                      return (
                        <tr key={d.id}>
                          <td className="mono" style={{ fontSize: "var(--text-xs)", whiteSpace: "nowrap" }}>
                            {formatDateTime(d.created_at, timeZone)}
                          </td>
                          <td>{d.channel_name}</td>
                          <td style={{ fontSize: "var(--text-xs)" }}>
                            {EVENT_TYPE_RU[d.event_type] ?? d.event_type}
                            {d.incident_id ? ` #${d.incident_id}` : ""}
                          </td>
                          <td>
                            <span className={`badge ${badge.cls}`}>{badge.label}</span>
                          </td>
                          <td style={{ fontSize: "var(--text-xs)", color: "var(--text-secondary)" }}>
                            {d.http_status ? `HTTP ${d.http_status}` : ""}
                            {d.http_status && d.error_message ? " · " : ""}
                            {d.error_message ?? (d.status === "sent" ? "OK" : "—")}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      </section>

      <div className="grid-2">
        <section className="card">
          <div className="card__header">
            <div>
              <h2 className="card__title">Сбор данных и интерфейс</h2>
              <p className="card__subtitle">
                Свежесть конвейера Уровня A (`sync` → `import` → `worker`) и параметры автообновления.
              </p>
            </div>
          </div>
          <div className="card__body stack-md">
            <div className="kv-list">
              <div className="kv-row">
                <span className="kv-row__key">Полный sync (EH + trail + archive)</span>
                <span className="mono" style={{ fontSize: "var(--text-xs)" }}>
                  {data.sync?.last_ok?.finished_at
                    ? `${data.sync.last_ok.status} · ${formatDateTime(data.sync.last_ok.finished_at, timeZone)}`
                    : "нет данных"}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-row__key">Быстрый sync (Уровень A, trail)</span>
                <span className="mono" style={{ fontSize: "var(--text-xs)" }}>
                  {data.sync?.last_fast_ok?.finished_at
                    ? `${data.sync.last_fast_ok.status} · ${formatDateTime(data.sync.last_fast_ok.finished_at, timeZone)}`
                    : "ещё не запускался"}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-row__key">Состояние worker</span>
                <span className={`badge ${data.worker.worker_ready ? "badge--ok" : "badge--danger"}`}>
                  {data.worker.worker_ready ? "Готов" : "Деградация"}
                </span>
              </div>
            </div>

            <div className="field">
              <label className="field__label" htmlFor="set-refresh">
                Автообновление экранов по умолчанию
              </label>
              <select
                id="set-refresh"
                className="select"
                value={uiRefresh}
                onChange={(e) => setUiRefresh(Number(e.target.value) as AutoRefreshInterval)}
              >
                <option value={0}>Выключено</option>
                <option value={15}>Каждые 15 секунд</option>
                <option value={30}>Каждые 30 секунд (рекомендуется)</option>
                <option value={60}>Каждые 60 секунд</option>
              </select>
            </div>

            <div className="field">
              <label className="field__label" htmlFor="set-mode">
                Рабочая точка воронки по умолчанию
              </label>
              <select
                id="set-mode"
                className="select"
                value={defaultMode}
                onChange={(e) => setDefaultMode(e.target.value as IncidentMode)}
              >
                <option value="strict">Строгий (0,5 % / обе модели)</option>
                <option value="sensitive">Чувствительный (1 %)</option>
                <option value="all">Все уровни (включая правила)</option>
              </select>
            </div>

            <div>
              <button
                type="button"
                className="btn btn--sm btn--primary"
                disabled={savingSettings}
                onClick={() => void handleSaveSettings()}
              >
                <Save size={13} aria-hidden="true" />
                {savingSettings ? "Сохранение…" : "Сохранить настройки"}
              </button>
            </div>
          </div>
        </section>

        <section className="card">
          <div className="card__header">
            <div className="row" style={{ gap: "8px" }}>
              <Bot size={16} aria-hidden="true" style={{ color: "var(--accent)" }} />
              <div>
                <h2 className="card__title">LLM-слой и диагностика</h2>
                <p className="card__subtitle">
                  Границы безопасности (`LLM_ENABLED`, `LLM_ALLOW_EXTERNAL`, loopback) задаются только в <code>.env</code>.
                </p>
              </div>
            </div>
          </div>
          <div className="card__body stack-md">
            <div className="row" style={{ gap: "8px", flexWrap: "wrap" }}>
              <span className={`badge ${data.llm.enabled ? "badge--ok" : "badge--neutral"}`}>
                {data.llm.enabled ? "LLM включён" : "LLM выключен"}
              </span>
              <LlmProfileBadge profile={data.llm.profile} />
              {data.llm.model && <span className="badge badge--neutral">{data.llm.model}</span>}
            </div>

            {(data.llm.profiles ?? []).map((p) => (
              <div key={p.profile} className="banner" style={{ padding: "8px 10px" }}>
                <div className="banner__text" style={{ fontSize: "var(--text-xs)" }}>
                  <strong>{p.label}</strong> ({p.base_url_host ?? "—"}) —{" "}
                  {p.ready ? (
                    <span style={{ color: "var(--success)" }}>готов ({p.models.join(", ") || p.default_model})</span>
                  ) : (
                    <span>недоступен: {p.reason}</span>
                  )}
                </div>
              </div>
            ))}

            <div className="row" style={{ gap: "8px", flexWrap: "wrap" }}>
              <select
                className="select"
                aria-label="Профиль LLM для проверки"
                value={llmProfile}
                onChange={(e) => setLlmProfile(e.target.value as LlmProfile)}
              >
                <option value="cloud-redacted">Облако · обезличено (cloud-redacted)</option>
                <option value="local-detailed">Локально · loopback (local-detailed)</option>
              </select>
              <button
                type="button"
                className="btn btn--sm"
                disabled={!data.llm.enabled || testingLlm}
                onClick={() => void handleTestLlm()}
              >
                <CheckCircle2 size={13} aria-hidden="true" />
                {testingLlm ? "Проверка…" : "Проверить связь с LLM"}
              </button>
            </div>

            {llmTestResult && (
              <div
                className={`banner ${llmTestResult.startsWith("OK") ? "banner--success" : "banner--danger"}`}
                style={{ padding: "8px 10px" }}
              >
                <div className="banner__text mono" style={{ fontSize: "var(--text-xs)" }}>
                  {llmTestResult}
                </div>
              </div>
            )}
          </div>
        </section>
      </div>

      <section className="card">
        <div className="card__header">
          <div className="row" style={{ gap: "8px" }}>
            <ShieldCheck size={16} aria-hidden="true" style={{ color: "var(--accent)" }} />
            <div>
              <h2 className="card__title">Учётные записи и серверные сессии</h2>
              <p className="card__subtitle">
                Управление пользователями выполняется локально через CLI:{" "}
                <code>python -m trailsentinel app create-user|disable-user|enable-user</code>.
              </p>
            </div>
          </div>
          <button
            type="button"
            className="btn btn--sm btn--danger"
            onClick={() => setLogoutAllOpen(true)}
          >
            <LogOut size={13} aria-hidden="true" />
            Выйти со всех устройств
          </button>
        </div>
        <div className="card__body">
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Пользователь</th>
                  <th>Роль</th>
                  <th>Статус</th>
                  <th>Активных сессий</th>
                  <th>Создан</th>
                </tr>
              </thead>
              <tbody>
                {data.users.map((u) => (
                  <tr key={u.id}>
                    <td>
                      <strong>{u.username}</strong>
                      {session?.user.id === u.id && (
                        <span className="badge badge--accent" style={{ marginInlineStart: "6px" }}>
                          вы
                        </span>
                      )}
                    </td>
                    <td>{u.role}</td>
                    <td>
                      <span className={`badge ${u.is_active ? "badge--ok" : "badge--danger"}`}>
                        {u.is_active ? "Активен" : "Отключён"}
                      </span>
                    </td>
                    <td className="mono num">{u.active_sessions}</td>
                    <td className="mono" style={{ fontSize: "var(--text-xs)" }}>
                      {formatDateTime(u.created_at, timeZone)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <DialogModal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title={form.id === null ? "Новый канал оповещений" : `Редактировать канал «${form.name}»`}
      >
        <form onSubmit={(e) => void handleSaveChannel(e)} className="stack-md">
          {formError && (
            <div className="banner banner--danger" role="alert">
              <div className="banner__text">{formError}</div>
            </div>
          )}

          <div className="grid-2">
            <div className="field">
              <label className="field__label" htmlFor="ch-name">
                Название канала
              </label>
              <input
                id="ch-name"
                className="input"
                required
                maxLength={120}
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="Например: SOC Telegram"
              />
            </div>

            <div className="field">
              <label className="field__label" htmlFor="ch-type">
                Тип канала
              </label>
              <select
                id="ch-type"
                className="select"
                disabled={form.id !== null}
                value={form.channel_type}
                onChange={(e) =>
                  setForm({ ...form, channel_type: e.target.value as NotificationChannelType })
                }
              >
                <option value="telegram">Telegram Bot</option>
                <option value="email">Email (SMTP)</option>
                <option value="webhook">Webhook (HTTPS)</option>
              </select>
            </div>
          </div>

          {form.channel_type === "telegram" && (
            <div className="field">
              <label className="field__label" htmlFor="ch-tg-chat">
                Chat ID (число или @channel)
              </label>
              <input
                id="ch-tg-chat"
                className="input mono"
                required
                value={form.chat_id}
                onChange={(e) => setForm({ ...form, chat_id: e.target.value })}
                placeholder="-1001234567890"
              />
            </div>
          )}

          {form.channel_type === "email" && (
            <div className="stack-sm">
              <div className="grid-2">
                <div className="field">
                  <label className="field__label" htmlFor="ch-smtp-host">
                    SMTP-сервер
                  </label>
                  <input
                    id="ch-smtp-host"
                    className="input mono"
                    required
                    value={form.smtp_host}
                    onChange={(e) => setForm({ ...form, smtp_host: e.target.value })}
                    placeholder="smtp.example.com"
                  />
                </div>
                <div className="field">
                  <label className="field__label" htmlFor="ch-smtp-port">
                    Порт
                  </label>
                  <input
                    id="ch-smtp-port"
                    type="number"
                    className="input mono"
                    required
                    min={1}
                    max={65535}
                    value={form.smtp_port}
                    onChange={(e) => setForm({ ...form, smtp_port: Number(e.target.value) })}
                  />
                </div>
              </div>
              <div className="grid-2">
                <div className="field">
                  <label className="field__label" htmlFor="ch-smtp-user">
                    Логин SMTP (опционально)
                  </label>
                  <input
                    id="ch-smtp-user"
                    className="input"
                    value={form.smtp_user}
                    onChange={(e) => setForm({ ...form, smtp_user: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label className="field__label" htmlFor="ch-smtp-from">
                    Отправитель (From)
                  </label>
                  <input
                    id="ch-smtp-from"
                    className="input"
                    required
                    value={form.from_addr}
                    onChange={(e) => setForm({ ...form, from_addr: e.target.value })}
                    placeholder="alerts@example.com"
                  />
                </div>
              </div>
              <div className="field">
                <label className="field__label" htmlFor="ch-smtp-to">
                  Получатели (через запятую)
                </label>
                <input
                  id="ch-smtp-to"
                  className="input"
                  required
                  value={form.to_addrs}
                  onChange={(e) => setForm({ ...form, to_addrs: e.target.value })}
                  placeholder="soc@example.com, lead@example.com"
                />
              </div>
              <div className="row" style={{ gap: "16px" }}>
                <label className="row" style={{ gap: "6px", fontSize: "var(--text-xs)" }}>
                  <input
                    type="checkbox"
                    checked={form.use_tls}
                    onChange={(e) => setForm({ ...form, use_tls: e.target.checked })}
                  />
                  STARTTLS
                </label>
                <label className="row" style={{ gap: "6px", fontSize: "var(--text-xs)" }}>
                  <input
                    type="checkbox"
                    checked={form.use_ssl}
                    onChange={(e) => setForm({ ...form, use_ssl: e.target.checked })}
                  />
                  SMTPS (SSL)
                </label>
              </div>
            </div>
          )}

          {form.channel_type === "webhook" && (
            <div className="stack-sm">
              <div className="field">
                <label className="field__label" htmlFor="ch-wh-url">
                  URL Webhook (HTTPS, приватные IP заблокированы от SSRF)
                </label>
                <input
                  id="ch-wh-url"
                  className="input mono"
                  required
                  value={form.url}
                  onChange={(e) => setForm({ ...form, url: e.target.value })}
                  placeholder="https://hooks.example.com/trailsentinel"
                />
              </div>
              <label className="row" style={{ gap: "6px", fontSize: "var(--text-xs)" }}>
                <input
                  type="checkbox"
                  checked={form.redacted}
                  onChange={(e) => setForm({ ...form, redacted: e.target.checked })}
                />
                Обезличивать ARN и идентификаторы сессий в теле Webhook (рекомендуется)
              </label>
            </div>
          )}

          <div className="stack-xs">
            <label className="field__label" htmlFor="ch-sec-mode">
              Секрет (токен Telegram / пароль SMTP / ключ HMAC Webhook)
            </label>
            <select
              id="ch-sec-mode"
              className="select"
              value={form.secretMode}
              onChange={(e) =>
                setForm({ ...form, secretMode: e.target.value as ChannelFormState["secretMode"] })
              }
            >
              {form.id !== null && <option value="keep">Оставить текущий секрет без изменений</option>}
              <option value="env">Ссылка на переменную .env (env:ALERT_... — рекомендуется)</option>
              <option value="inline">Ввести напрямую (write-only, скрыт в GET)</option>
              <option value="clear">Без секрета / очистить</option>
            </select>
            {form.secretMode === "env" && (
              <input
                className="input mono"
                value={form.secret_ref}
                onChange={(e) => setForm({ ...form, secret_ref: e.target.value })}
                placeholder="env:ALERT_TELEGRAM_BOT_TOKEN"
              />
            )}
            {form.secretMode === "inline" && (
              <input
                type="password"
                className="input mono"
                autoComplete="new-password"
                value={form.secret_value}
                onChange={(e) => setForm({ ...form, secret_value: e.target.value })}
                placeholder="Введите секрет (не будет показан повторно)"
              />
            )}
            <span style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
              Разрешённые префиксы <code>env:</code>: {data.allowed_env_prefixes.join(", ")}
            </span>
          </div>

          <div className="grid-3">
            <div className="field">
              <label className="field__label" htmlFor="ch-prio">
                Мин. приоритет
              </label>
              <select
                id="ch-prio"
                className="select"
                value={form.min_priority}
                onChange={(e) => setForm({ ...form, min_priority: e.target.value as Priority })}
              >
                <option value="high">Только high</option>
                <option value="medium">medium и выше</option>
                <option value="low">Все (low+)</option>
              </select>
            </div>
            <div className="field">
              <label className="field__label" htmlFor="ch-cd">
                Cooldown (мин)
              </label>
              <input
                id="ch-cd"
                type="number"
                className="input mono"
                min={0}
                max={1440}
                value={form.cooldown_minutes}
                onChange={(e) => setForm({ ...form, cooldown_minutes: Number(e.target.value) })}
              />
            </div>
            <div className="field">
              <label className="field__label" htmlFor="ch-max">
                Лимит в час
              </label>
              <input
                id="ch-max"
                type="number"
                className="input mono"
                min={1}
                max={500}
                value={form.max_per_hour}
                onChange={(e) => setForm({ ...form, max_per_hour: Number(e.target.value) })}
              />
            </div>
          </div>

          <div className="row" style={{ gap: "16px" }}>
            <label className="row" style={{ gap: "6px", fontSize: "var(--text-xs)" }}>
              <input
                type="checkbox"
                checked={form.enabled}
                onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
              />
              Канал включён
            </label>
            <label className="row" style={{ gap: "6px", fontSize: "var(--text-xs)" }}>
              <input
                type="checkbox"
                checked={form.notify_on_suppressed}
                onChange={(e) => setForm({ ...form, notify_on_suppressed: e.target.checked })}
              />
              Отправлять даже подавленные (suppressed)
            </label>
          </div>

          <div className="row" style={{ justifyContent: "flex-end", gap: "8px" }}>
            <button type="button" className="btn btn--sm" onClick={() => setModalOpen(false)}>
              Отмена
            </button>
            <button type="submit" className="btn btn--sm btn--primary" disabled={savingChannel}>
              {savingChannel ? "Сохранение…" : "Сохранить канал"}
            </button>
          </div>
        </form>
      </DialogModal>

      <DialogModal
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        title="Удалить канал оповещений?"
      >
        <div className="stack-md">
          <p style={{ margin: 0, fontSize: "var(--text-sm)" }}>
            Канал <strong>{deleteTarget?.name}</strong> и связанная история его доставок будут удалены.
          </p>
          <div className="row" style={{ justifyContent: "flex-end", gap: "8px" }}>
            <button type="button" className="btn btn--sm" onClick={() => setDeleteTarget(null)}>
              Отмена
            </button>
            <button
              type="button"
              className="btn btn--sm btn--danger"
              disabled={deleting}
              onClick={() => void handleDeleteChannel()}
            >
              {deleting ? "Удаление…" : "Удалить"}
            </button>
          </div>
        </div>
      </DialogModal>

      <DialogModal
        open={logoutAllOpen}
        onClose={() => setLogoutAllOpen(false)}
        title="Выйти со всех устройств?"
      >
        <div className="stack-md">
          <p style={{ margin: 0, fontSize: "var(--text-sm)" }}>
            Все активные серверные сессии вашей учётной записи (включая текущую) будут мгновенно отозваны.
          </p>
          <div className="row" style={{ justifyContent: "flex-end", gap: "8px" }}>
            <button type="button" className="btn btn--sm" onClick={() => setLogoutAllOpen(false)}>
              Отмена
            </button>
            <button
              type="button"
              className="btn btn--sm btn--danger"
              disabled={loggingOutAll}
              onClick={() => void handleLogoutAll()}
            >
              {loggingOutAll ? "Отзыв сессий…" : "Выйти везде"}
            </button>
          </div>
        </div>
      </DialogModal>
    </div>
  );
}
