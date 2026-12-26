import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertOctagon,
  ArrowRight,
  Cpu,
  Database,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { ApiError, api } from "../api/client";
import type { StatusResponse } from "../api/types";
import { usePreferences } from "../context/PreferencesContext";
import { useAutoRefresh } from "../hooks/useAutoRefresh";
import {
  DATASET_LABELS,
  formatDateTime,
  formatInt,
  formatPercent,
  formatScore,
} from "../utils/format";
import { CopyText, ErrorBanner, LoadingBlock } from "../components/StateBlocks";
import { LlmProfileBadge, LlmReportPanel } from "../components/LlmBlocks";

interface ModelEntry {
  name?: string;
  kind?: string;
  variant?: string;
  metric?: string;
  content_sha256?: string;
  threshold_01?: number;
  threshold_005?: number;
  thresholds?: Record<string, number>;
  min_events?: Record<string, number>;
}

function extractModelsList(modelsObj: Record<string, unknown> | null): ModelEntry[] {
  if (!modelsObj) return [];
  const defaultVariant = typeof modelsObj.variant === "string" ? modelsObj.variant : undefined;
  const raw = modelsObj.models;
  if (Array.isArray(raw)) {
    return raw
      .filter((item): item is ModelEntry => Boolean(item && typeof item === "object"))
      .map((item) => ({ variant: defaultVariant, ...item }));
  }
  if (raw && typeof raw === "object") {
    return Object.entries(raw as Record<string, unknown>).map(([k, v]) => ({
      name: k,
      kind: k,
      variant: defaultVariant,
      ...(v && typeof v === "object" ? (v as ModelEntry) : {}),
    }));
  }
  return [];
}

export function formatModelThreshold(m: ModelEntry): string {
  const thr = m.thresholds ?? {};
  const t01 = m.threshold_01 ?? thr["fpr_0.01"] ?? thr["0.01"] ?? thr.thr_01;
  const t005 = m.threshold_005 ?? thr["fpr_0.005"] ?? thr["0.005"] ?? thr.thr_005;
  if (typeof t01 === "number" || typeof t005 === "number") {
    return `${formatScore(t01, 4)} / ${formatScore(t005, 4)}`;
  }
  if (m.min_events && typeof m.min_events === "object") {
    const r1 = m.min_events.r1 ?? 1;
    const r2 = m.min_events.r2 ?? 3;
    const r3 = m.min_events.r3 ?? 1;
    return `R1≥${r1} · R2≥${r2} · R3≥${r3}`;
  }
  return "—";
}

export function OverviewPage() {
  const { timeZone, autoRefreshSeconds } = usePreferences();
  const [data, setData] = useState<StatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    setError(null);
    try {
      const res = await api.getStatus(signal);
      setData(res);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      setError(err instanceof ApiError ? err.detail : "Не удалось загрузить статус системы.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const ac = new AbortController();
    void load(ac.signal);
    return () => ac.abort();
  }, [load]);

  useAutoRefresh({
    intervalSeconds: autoRefreshSeconds,
    onTick: () => load(),
  });

  if (loading && !data) return <LoadingBlock text="Загрузка состояния моделей и хранилища…" />;
  if (error && !data) return <ErrorBanner message={error} onRetry={() => void load()} />;
  if (!data) return null;

  const { worker, post_cut_summary: postCut, storage, incidents, suppressions } = data;
  const modelsList = extractModelsList(worker.models);
  const activeHigh = incidents.active_by_priority.high ?? 0;
  const activeMedium = incidents.active_by_priority.medium ?? 0;
  const activeLow = incidents.active_by_priority.low ?? 0;
  const activeTotal = activeHigh + activeMedium + activeLow;

  return (
    <div className="stack-md">
      <div className="page-head">
        <div>
          <h1 className="page-head__title">Обзор и статус модели</h1>
          <p className="page-head__desc">
            Целостность замороженной связки S4, состояние фонового worker и сводка хранилища без вызовов AWS.
          </p>
        </div>
        <div className="row">
          <span style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
            Снимок: {formatDateTime(data.generated_at, timeZone)}
          </span>
          <button type="button" className="btn btn--sm" onClick={() => void load()}>
            <RefreshCw size={14} aria-hidden="true" />
            Обновить
          </button>
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}

      {!worker.ready && (
        <div className="banner banner--danger" role="alert">
          <ShieldAlert size={20} className="banner__icon" aria-hidden="true" />
          <div style={{ flex: 1 }}>
            <div className="banner__title">Детекция не готова (деградированный режим)</div>
            <div className="banner__text">
              Причина: <strong>{worker.validation_error ?? "связка моделей не прошла проверку"}</strong>.
              Фоновый worker не записывает фиктивных оценок до восстановления целостности артефактов S4 и успешного запуска{" "}
              <code>python -m trailsentinel worker --once</code>.
            </div>
          </div>
        </div>
      )}

      <div className="kpi-grid">
        <div className={`kpi-card ${worker.ready ? "kpi-card--success" : "kpi-card--danger"}`}>
          <div className="kpi-card__top">
            <span>Связка моделей и worker</span>
            {worker.ready ? (
              <ShieldCheck size={16} style={{ color: "var(--success)" }} aria-hidden="true" />
            ) : (
              <ShieldAlert size={16} style={{ color: "var(--danger)" }} aria-hidden="true" />
            )}
          </div>
          <div className="kpi-card__value" style={{ color: worker.ready ? "var(--success)" : "var(--danger)" }}>
            {worker.ready ? "Готов" : "Не готов"}
          </div>
          <div className="kpi-card__meta">
            Оценено сессий own: <strong className="num">{formatInt(worker.scored_sessions)}</strong> · Heartbeat:{" "}
            {formatDateTime(worker.last_heartbeat, timeZone)}
          </div>
        </div>

        <div className={`kpi-card ${activeHigh > 0 ? "kpi-card--danger" : ""}`}>
          <div className="kpi-card__top">
            <span>Активные инциденты (own)</span>
            <AlertOctagon size={16} style={{ color: activeHigh > 0 ? "var(--danger)" : "var(--text-muted)" }} aria-hidden="true" />
          </div>
          <div className="kpi-card__value">{formatInt(activeTotal)}</div>
          <div className="kpi-card__meta">
            Высокий: <strong style={{ color: "var(--danger)" }}>{formatInt(activeHigh)}</strong> · Средний:{" "}
            <strong>{formatInt(activeMedium)}</strong> · Низкий: <strong>{formatInt(activeLow)}</strong> · Всего:{" "}
            {formatInt(incidents.total)}
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-card__top">
            <span>Доля тревог после среза (cut)</span>
            <Activity size={16} style={{ color: "var(--accent)" }} aria-hidden="true" />
          </div>
          <div className="kpi-card__value">
            {postCut ? formatPercent(postCut.priorities.high_rate, 2) : "—"}
          </div>
          <div className="kpi-card__meta">
            {postCut ? (
              <>
                Строгий (high): <strong>{postCut.priorities.high}</strong> из{" "}
                <strong>{postCut.evaluated_sessions}</strong> оценённых после{" "}
                <code>{postCut.cut.slice(0, 10)}</code> (всего инцидентов:{" "}
                {formatPercent(postCut.priorities.incidents_rate, 2)})
              </>
            ) : (
              "Нет данных post-cut для текущей связки"
            )}
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-card__top">
            <span>Правила подавления (Suppression)</span>
            <Database size={16} style={{ color: "var(--text-muted)" }} aria-hidden="true" />
          </div>
          <div className="kpi-card__value">{formatInt(suppressions.active)}</div>
          <div className="kpi-card__meta">
            Действующих правил (всего в аудите: {formatInt(suppressions.total)}) · Подавлено инцидентов:{" "}
            {formatInt(incidents.by_status.suppressed ?? 0)}
          </div>
        </div>
      </div>

      <div className="grid-2">
        <section className="card">
          <div className="card__header">
            <div>
              <div className="card__title">
                <Cpu size={16} aria-hidden="true" />
                Замороженная связка моделей S4
              </div>
              <div className="card__subtitle">
                Проверка SHA-256 артефактов, словаря, ip-ranges.json и версий признаков
              </div>
            </div>
            <Link to="/replay" className="btn btn--sm">
              Демо Replay <ArrowRight size={13} aria-hidden="true" />
            </Link>
          </div>
          <div className="card__body stack-md">
            <div className="kv-grid">
              <div className="kv-item">
                <span className="kv-item__k">Срез обучения (slice)</span>
                <span className="kv-item__v mono">{worker.slice_name ?? "—"}</span>
              </div>
              <div className="kv-item">
                <span className="kv-item__k">SHA-256 связки</span>
                <CopyText value={worker.bundle_sha256} truncateHead={16} />
              </div>
              <div className="kv-item">
                <span className="kv-item__k">SHA-256 среза</span>
                <CopyText value={worker.slice_sha256} truncateHead={16} />
              </div>
              <div className="kv-item">
                <span className="kv-item__k">SHA-256 ip-ranges.json</span>
                <CopyText value={worker.ip_ranges_sha256} truncateHead={16} />
              </div>
              <div className="kv-item">
                <span className="kv-item__k">Последний checkpoint</span>
                <span className="kv-item__v">{formatDateTime(worker.checkpoint_at, timeZone)}</span>
              </div>
              <div className="kv-item">
                <span className="kv-item__k">Последний прогон worker</span>
                <span className="kv-item__v">{formatDateTime(worker.last_run_at, timeZone)}</span>
              </div>
            </div>

            {modelsList.length > 0 && (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Модель</th>
                      <th>SHA-256</th>
                      <th>Порог 1 % / 0,5 %</th>
                    </tr>
                  </thead>
                  <tbody>
                    {modelsList.map((m, idx) => (
                        <tr key={m.name ?? idx}>
                          <td>
                            <div style={{ fontWeight: 500 }}>{m.name ?? m.kind ?? "model"}</div>
                            {(m.variant || m.metric) && (
                              <div style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
                                {[m.variant ? `вариант: ${m.variant}` : null, m.metric ?? null]
                                  .filter(Boolean)
                                  .join(" · ")}
                              </div>
                            )}
                          </td>
                          <td>
                            <CopyText value={m.content_sha256} truncateHead={12} />
                          </td>
                          <td className="mono num" style={{ fontSize: "var(--text-xs)", whiteSpace: "nowrap" }}>
                            {formatModelThreshold(m)}
                          </td>
                        </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>

        <section className="card">
          <div className="card__header">
            <div>
              <div className="card__title">
                <Activity size={16} aria-hidden="true" />
                Контроль ложных тревог после среза (post-cut)
              </div>
              <div className="card__subtitle">
                Свежие сессии own после {postCut ? formatDateTime(postCut.cut, timeZone) : "даты среза"}
              </div>
            </div>
            <Link to="/incidents" className="btn btn--sm btn--primary">
              К инцидентам <ArrowRight size={13} aria-hidden="true" />
            </Link>
          </div>
          <div className="card__body stack-md">
            {postCut ? (
              <>
                <div className="row" style={{ fontSize: "var(--text-xs)", color: "var(--text-secondary)" }}>
                  <span>
                    Всего сессий: <strong className="num">{formatInt(postCut.total_sessions)}</strong>
                  </span>
                  <span>
                    · Оценено моделью: <strong className="num">{formatInt(postCut.evaluated_sessions)}</strong>
                  </span>
                  <span>
                    · Пустых после direct: <strong className="num">{formatInt(postCut.skipped_empty)}</strong>
                  </span>
                </div>

                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Сигнал / Порог</th>
                        <th>Срабатываний</th>
                        <th>Доля от оценённых</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr>
                        <td>LSTM-AE (порог 1 % / 0,5 %)</td>
                        <td className="num">
                          {postCut.lstm_01.alerts} / {postCut.lstm_005.alerts}
                        </td>
                        <td className="num">
                          {formatPercent(postCut.lstm_01.rate, 2)} / {formatPercent(postCut.lstm_005.rate, 2)}
                        </td>
                      </tr>
                      <tr>
                        <td>Марков-1 (порог 1 % / 0,5 %)</td>
                        <td className="num">
                          {postCut.markov_01.alerts} / {postCut.markov_005.alerts}
                        </td>
                        <td className="num">
                          {formatPercent(postCut.markov_01.rate, 2)} / {formatPercent(postCut.markov_005.rate, 2)}
                        </td>
                      </tr>
                      <tr>
                        <td>Согласие обеих моделей (1 % / 0,5 %)</td>
                        <td className="num">
                          {postCut.both_01.alerts} / {postCut.both_005.alerts}
                        </td>
                        <td className="num">
                          {formatPercent(postCut.both_01.rate, 2)} / {formatPercent(postCut.both_005.rate, 2)}
                        </td>
                      </tr>
                      <tr>
                        <td>Приоритет High / Medium / Low</td>
                        <td className="num">
                          {postCut.priorities.high} / {postCut.priorities.medium} / {postCut.priorities.low}
                        </td>
                        <td className="num">{formatPercent(postCut.priorities.incidents_rate, 2)}</td>
                      </tr>
                      <tr>
                        <td>Правила R1 / R2 / R3 (R3 без авто-инцидента)</td>
                        <td className="num">
                          {postCut.rules.r1} / {postCut.rules.r2} / {postCut.rules.r3}
                        </td>
                        <td className="num" style={{ color: "var(--text-muted)" }}>
                          R3 только в карточке
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </>
            ) : (
              <p style={{ fontSize: "var(--text-sm)", color: "var(--text-muted)" }}>
                Сводка post-cut появится после запуска worker с замороженной связкой.
              </p>
            )}
          </div>
        </section>
      </div>

      <section className="card">
        <div className="card__header">
          <div>
            <div className="card__title">
              LLM-анализ и сводка за период
              {data.llm && <LlmProfileBadge profile={data.llm.profile} />}
            </div>
            <div className="card__subtitle">
              {data.llm
                ? data.llm.any_ready ?? data.llm.ready
                  ? `Доступно профилей: ${(data.llm.profiles ?? []).filter((p) => p.ready).map((p) => `${p.label} (${p.models.join(", ")})`).join(" · ") || `${data.llm.model ?? "—"}`} — запуск строго по кнопке`
                  : data.llm.reason ?? "LLM-слой отключён"
                : "Опциональный модуль (LLM_ENABLED=false по умолчанию)"}
            </div>
          </div>
          {data.llm && (
            <span className={`badge ${(data.llm.any_ready ?? data.llm.ready) ? "badge--success" : "badge--neutral"}`}>
              {(data.llm.any_ready ?? data.llm.ready) ? "LLM готов" : data.llm.enabled ? "LLM не готов" : "LLM выключен"}
            </span>
          )}
        </div>
        <div className="card__body">
          <LlmReportPanel
            mode="period"
            dataset="own"
            title="Аналитическая сводка мониторинга"
            subtitle="Строится по агрегированным счётчикам сессий, инцидентов и подавлений без отправки сырых логов."
          />
        </div>
      </section>

      <section className="card">
        <div className="card__header">
          <div>
            <div className="card__title">
              <Database size={16} aria-hidden="true" />
              Хранилище PostgreSQL по наборам данных
            </div>
            <div className="card__subtitle">
              Импортировано файлов: {formatInt(storage.ingest_files.total)} (ошибок:{" "}
              {formatInt(storage.ingest_files.errors)}) · Последний импорт:{" "}
              {formatDateTime(storage.ingest_files.last_imported_at, timeZone)}
            </div>
          </div>
          <div className="row">
            <Link to="/sessions" className="btn btn--sm">
              Сессии
            </Link>
            <Link to="/events" className="btn btn--sm">
              События
            </Link>
          </div>
        </div>
        <div className="table-wrap" role="region" aria-label="Наборы данных в хранилище" tabIndex={0}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Набор</th>
                <th>Сессий</th>
                <th>Событий</th>
                <th>Открытых сессий</th>
                <th>Диапазон времени</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(storage.datasets).map(([ds, stat]) => (
                <tr key={ds}>
                  <td>
                    <strong>{DATASET_LABELS[ds] ?? ds}</strong>
                  </td>
                  <td className="num">{formatInt(stat.sessions)}</td>
                  <td className="num">{formatInt(stat.events)}</td>
                  <td className="num">{formatInt(stat.open_sessions)}</td>
                  <td style={{ fontSize: "var(--text-xs)", color: "var(--text-secondary)" }}>
                    {formatDateTime(stat.first_at, timeZone)} — {formatDateTime(stat.last_at, timeZone)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
