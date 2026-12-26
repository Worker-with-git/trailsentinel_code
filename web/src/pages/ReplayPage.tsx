import { useCallback, useEffect, useState } from "react";
import {
  CheckCircle2,
  FastForward,
  Pause,
  Play,
  ShieldAlert,
  ShieldCheck,
  SkipForward,
  Square,
  Trash2,
  X,
} from "lucide-react";
import { ApiError, api } from "../api/client";
import type {
  ReplayItemRow,
  ReplayMixMode,
  ReplayRunDetailResponse,
  ReplayRunListItem,
  ReplaySourcesResponse,
} from "../api/types";
import { usePreferences } from "../context/PreferencesContext";
import {
  MIX_MODE_LABELS,
  formatDateTime,
  formatDuration,
  formatInt,
  formatPercent,
} from "../utils/format";
import { PriorityBadge, ReplayStatusBadge } from "../components/Badges";
import { DialogModal } from "../components/DialogModal";
import { SessionXRay } from "../components/SessionXRay";
import { EmptyState, ErrorBanner, LoadingBlock } from "../components/StateBlocks";

export function ReplayPage() {
  const { timeZone } = usePreferences();

  const [sources, setSources] = useState<ReplaySourcesResponse | null>(null);
  const [runs, setRuns] = useState<ReplayRunListItem[]>([]);
  const [selectedRunId, setSelectedRunId] = useState<number | null>(null);
  const [runDetail, setRunDetail] = useState<ReplayRunDetailResponse | null>(null);
  const [selectedItem, setSelectedItem] = useState<ReplayItemRow | null>(null);

  const [loadingInit, setLoadingInit] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionBusy, setActionBusy] = useState(false);

  const [sourceBatch, setSourceBatch] = useState("");
  const [mixMode, setMixMode] = useState<ReplayMixMode>("interleaved");
  const [includeBg, setIncludeBg] = useState(true);
  const [bgLimit, setBgLimit] = useState(20);
  const [speed, setSpeed] = useState(2);
  const [autoStart, setAutoStart] = useState(true);
  const [creating, setCreating] = useState(false);

  const [itemStatusFilter, setItemStatusFilter] = useState<"all" | "scored" | "pending">("all");
  const [onlyAlerts, setOnlyAlerts] = useState(false);

  const [confirmDelete, setConfirmDelete] = useState<number | null>(null);

  const loadRunsAndSources = useCallback(async (signal?: AbortSignal) => {
    try {
      const [srcRes, runsRes] = await Promise.all([
        api.getReplaySources(signal),
        api.listReplayRuns(30, 0, signal),
      ]);
      setSources(srcRes);
      setRuns(runsRes.items);
      if (srcRes.batches.length > 0) {
        const rec = srcRes.batches.find((b) => b.recommended) ?? srcRes.batches[0];
        setSourceBatch((prev) => prev || rec.batch);
      }
      setBgLimit((prev) => prev || srcRes.background.default_limit);
      setSelectedRunId((prev) => {
        if (prev && runsRes.items.some((r) => r.id === prev)) return prev;
        return runsRes.items[0]?.id ?? null;
      });
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      setError(err instanceof ApiError ? err.detail : "Не удалось загрузить источники Replay.");
    } finally {
      setLoadingInit(false);
    }
  }, []);

  useEffect(() => {
    const ac = new AbortController();
    void loadRunsAndSources(ac.signal);
    return () => ac.abort();
  }, [loadRunsAndSources]);

  const loadRunDetail = useCallback(
    async (runId: number, signal?: AbortSignal) => {
      try {
        const res = await api.getReplayRun(
          runId,
          { item_status: itemStatusFilter, only_alerts: onlyAlerts, limit: 200, offset: 0 },
          signal,
        );
        setRunDetail(res);
        setRuns((prev) =>
          prev.map((r) =>
            r.id === res.id
              ? {
                  ...r,
                  status: res.status,
                  processed_sessions: res.processed_sessions,
                  progress_pct: res.progress_pct,
                  pending_steps: res.pending_steps,
                }
              : r,
          ),
        );
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setError(err instanceof ApiError ? err.detail : "Не удалось обновить состояние прогона.");
      }
    },
    [itemStatusFilter, onlyAlerts],
  );

  useEffect(() => {
    if (!selectedRunId) {
      setRunDetail(null);
      setSelectedItem(null);
      return;
    }
    const ac = new AbortController();
    void loadRunDetail(selectedRunId, ac.signal);
    return () => ac.abort();
  }, [selectedRunId, loadRunDetail]);

  const shouldPoll = Boolean(
    selectedRunId &&
      runDetail &&
      (runDetail.status === "running" ||
        runDetail.status === "pending" ||
        runDetail.pending_steps > 0),
  );

  useEffect(() => {
    if (!shouldPoll || !selectedRunId) return;
    const timer = window.setInterval(() => {
      void loadRunDetail(selectedRunId);
    }, 1200);
    return () => window.clearInterval(timer);
  }, [shouldPoll, selectedRunId, loadRunDetail]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sourceBatch) return;
    setError(null);
    setCreating(true);
    try {
      const created = await api.createReplayRun({
        source_batch: sourceBatch,
        include_background: includeBg,
        background_limit: includeBg ? bgLimit : 0,
        speed,
        mix_mode: mixMode,
        auto_start: autoStart,
      });
      setRunDetail(created);
      setSelectedRunId(created.id);
      setSelectedItem(null);
      await loadRunsAndSources();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Не удалось создать прогон Replay.");
    } finally {
      setCreating(false);
    }
  };

  const runAction = async (fn: (id: number) => Promise<ReplayRunDetailResponse>) => {
    if (!selectedRunId) return;
    setActionBusy(true);
    setError(null);
    try {
      const updated = await fn(selectedRunId);
      setRunDetail(updated);
      setRuns((prev) =>
        prev.map((r) =>
          r.id === updated.id
            ? {
                ...r,
                status: updated.status,
                processed_sessions: updated.processed_sessions,
                progress_pct: updated.progress_pct,
                pending_steps: updated.pending_steps,
              }
            : r,
        ),
      );
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Ошибка управления прогоном.");
    } finally {
      setActionBusy(false);
    }
  };

  const handleDelete = async () => {
    if (!confirmDelete) return;
    setActionBusy(true);
    setError(null);
    try {
      await api.deleteReplayRun(confirmDelete);
      setConfirmDelete(null);
      if (selectedRunId === confirmDelete) {
        setSelectedRunId(null);
        setRunDetail(null);
        setSelectedItem(null);
      }
      await loadRunsAndSources();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Не удалось удалить прогон.");
    } finally {
      setActionBusy(false);
    }
  };

  if (loadingInit) return <LoadingBlock text="Загрузка источников и прогонов Replay…" />;

  const activeBatchInfo = sources?.batches.find((b) => b.batch === sourceBatch) ?? null;
  const metrics = runDetail?.metrics;
  const isFinished = runDetail?.status === "completed" || runDetail?.status === "stopped";

  return (
    <div className="stack-md">
      <div className="page-head">
        <div>
          <h1 className="page-head__title">Replay — изолированная живая демонстрация</h1>
          <p className="page-head__desc">
            Воспроизведение синтетических атак и фона own через замороженную связку S4 с живыми метриками и пошаговым разбором.
          </p>
        </div>
      </div>

      <div className="banner banner--success">
        <ShieldCheck size={18} className="banner__icon" aria-hidden="true" />
        <div className="banner__text">
          <strong>Полная изоляция данных:</strong> прогон записывает результаты только в{" "}
          <code>replay_runs</code> и <code>replay_items</code>. Боевые таблицы{" "}
          <code>events</code>, <code>sessions</code>, <code>session_scores</code> и <code>incidents</code> не изменяются; сброс полностью очищает состояние демо.
        </div>
      </div>

      {sources && !sources.worker_ready && (
        <div className="banner banner--warning">
          <ShieldAlert size={18} className="banner__icon" aria-hidden="true" />
          <div className="banner__text">
            <strong>Фоновый worker не готов или не запущен в цикле.</strong> Для живого воспроизведения запустите{" "}
            <code>python -m trailsentinel worker --loop</code>.
          </div>
        </div>
      )}

      {error && <ErrorBanner message={error} />}

      <div className="grid-asymmetric">
        <div className="stack-md">
          <form className="card" onSubmit={handleCreate}>
            <div className="card__header">
              <div className="card__title">Новый прогон Replay</div>
            </div>
            <div className="card__body stack-md">
              <label className="field">
                <span className="field__label">Партия сценариев (synthetic)</span>
                <select
                  className="select"
                  value={sourceBatch}
                  onChange={(e) => setSourceBatch(e.target.value)}
                  required
                >
                  {(sources?.batches ?? []).map((b) => (
                    <option key={b.batch} value={b.batch}>
                      {b.batch} {b.recommended ? "★" : ""} ({b.attacks_count} атак, {b.benign_count} контр.)
                    </option>
                  ))}
                </select>
                {activeBatchInfo && (
                  <span className="field__hint">
                    Сессий: {activeBatchInfo.sessions_count} · Событий: {formatInt(activeBatchInfo.events_count)} ·
                    Семейств: {activeBatchInfo.families.length}
                  </span>
                )}
              </label>

              <label className="field">
                <span className="field__label">Режим перемешивания</span>
                <select
                  className="select"
                  value={mixMode}
                  onChange={(e) => setMixMode(e.target.value as ReplayMixMode)}
                >
                  {(sources?.mix_modes ?? ["interleaved", "chronological", "attacks_first"]).map((m) => (
                    <option key={m} value={m}>
                      {MIX_MODE_LABELS[m]?.label ?? m}
                    </option>
                  ))}
                </select>
                <span className="field__hint">{MIX_MODE_LABELS[mixMode]?.desc}</span>
              </label>

              <div className="stack-sm">
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={includeBg}
                    onChange={(e) => setIncludeBg(e.target.checked)}
                  />
                  <span>Вмешать фоновые сессии own</span>
                </label>
                {includeBg && (
                  <label className="field">
                    <span className="field__label">Количество фоновых сессий own</span>
                    <input
                      className="input num"
                      type="number"
                      min={1}
                      max={sources?.background.max_limit ?? 200}
                      value={bgLimit}
                      onChange={(e) => setBgLimit(Math.max(1, Number(e.target.value) || 1))}
                    />
                  </label>
                )}
              </div>

              <label className="field">
                <span className="field__label">Скорость воспроизведения (сессий/тик)</span>
                <select
                  className="select"
                  value={speed}
                  onChange={(e) => setSpeed(Number(e.target.value))}
                >
                  <option value={0.5}>0.5× (медленно для рассказа)</option>
                  <option value={1}>1× (1 сессия/сек)</option>
                  <option value={2}>2× (комфортный темп)</option>
                  <option value={5}>5× (быстрый)</option>
                  <option value={10}>10× (ускоренный)</option>
                </select>
              </label>

              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={autoStart}
                  onChange={(e) => setAutoStart(e.target.checked)}
                />
                <span>Запустить сразу (иначе стартовать на паузе)</span>
              </label>

              <button
                type="submit"
                className="btn btn--primary"
                disabled={creating || !sourceBatch}
              >
                <Play size={14} aria-hidden="true" />
                {creating
                  ? "Создание прогона…"
                  : autoStart
                    ? "Создать и запустить Replay"
                    : "Создать прогон на паузе"}
              </button>
            </div>
          </form>

          <section className="card">
            <div className="card__header">
              <div className="card__title">Прогоны ({runs.length})</div>
            </div>
            {runs.length === 0 ? (
              <EmptyState title="Прогонов пока нет" description="Создайте первый демо-прогон в форме выше." />
            ) : (
              <div className="stack-sm" style={{ padding: "8px" }}>
                {runs.map((r) => (
                  <button
                    key={r.id}
                    type="button"
                    className="btn"
                    style={{
                      justifyContent: "space-between",
                      blockSize: "auto",
                      padding: "8px 10px",
                      borderColor: selectedRunId === r.id ? "var(--accent)" : undefined,
                      background: selectedRunId === r.id ? "var(--accent-soft)" : undefined,
                    }}
                    onClick={() => {
                      setSelectedRunId(r.id);
                      setSelectedItem(null);
                    }}
                  >
                    <div style={{ textAlign: "start", minInlineSize: 0 }}>
                      <div style={{ fontWeight: 600 }} className="cell-trunc">
                        #{r.id} · {r.source_batch}
                      </div>
                      <div style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }} className="num">
                        {r.processed_sessions}/{r.total_sessions} ({r.progress_pct.toFixed(0)} %)
                      </div>
                    </div>
                    <ReplayStatusBadge status={r.status} />
                  </button>
                ))}
              </div>
            )}
          </section>
        </div>

        <div className="stack-md">
          {!runDetail ? (
            <section className="card">
              <EmptyState
                title="Выберите или запустите прогон Replay"
                description="Рекомендуемая тестовая партия s04-test-20261207 содержит 30 атак разных семейств и 6 контрольных сессий inept-user."
              />
            </section>
          ) : (
            <>
              <section className="card">
                <div className="card__header">
                  <div>
                    <div className="row">
                      <span className="card__title">
                        #{runDetail.id} · {runDetail.name}
                      </span>
                      <ReplayStatusBadge status={runDetail.status} />
                      {runDetail.pending_steps > 0 && (
                        <span className="badge badge--accent">Ожидает шагов: {runDetail.pending_steps}</span>
                      )}
                    </div>
                    <div className="card__subtitle">
                      Партия: {runDetail.source_batch} · Скорость: {runDetail.speed}× · Создан:{" "}
                      {formatDateTime(runDetail.created_at, timeZone)}
                    </div>
                  </div>

                  <div className="row">
                    {runDetail.status === "running" ? (
                      <button
                        type="button"
                        className="btn btn--sm"
                        disabled={actionBusy}
                        onClick={() => void runAction((id) => api.pauseReplayRun(id))}
                      >
                        <Pause size={13} aria-hidden="true" />
                        Пауза
                      </button>
                    ) : !isFinished ? (
                      <button
                        type="button"
                        className="btn btn--sm btn--primary"
                        disabled={actionBusy}
                        onClick={() => void runAction((id) => api.resumeReplayRun(id))}
                      >
                        <Play size={13} aria-hidden="true" />
                        Продолжить
                      </button>
                    ) : null}

                    {!isFinished && (
                      <>
                        <button
                          type="button"
                          className="btn btn--sm"
                          disabled={actionBusy}
                          onClick={() => void runAction((id) => api.stepReplayRun(id, 1))}
                          title="Выполнить ровно 1 сессию и встать на паузу"
                        >
                          <SkipForward size={13} aria-hidden="true" />
                          Шаг +1
                        </button>
                        <button
                          type="button"
                          className="btn btn--sm"
                          disabled={actionBusy}
                          onClick={() => void runAction((id) => api.stepReplayRun(id, 5))}
                          title="Выполнить 5 сессий и встать на паузу"
                        >
                          <FastForward size={13} aria-hidden="true" />
                          +5
                        </button>
                        <button
                          type="button"
                          className="btn btn--sm"
                          disabled={actionBusy}
                          onClick={() => void runAction((id) => api.stopReplayRun(id))}
                        >
                          <Square size={13} aria-hidden="true" />
                          Стоп
                        </button>
                      </>
                    )}

                    <button
                      type="button"
                      className="btn btn--sm btn--danger"
                      disabled={actionBusy}
                      onClick={() => setConfirmDelete(runDetail.id)}
                      title="Полностью удалить прогон и все его записи"
                    >
                      <Trash2 size={13} aria-hidden="true" />
                      Сброс
                    </button>
                  </div>
                </div>

                <div className="card__body stack-sm">
                  <div className="row row--between" style={{ fontSize: "var(--text-xs)" }}>
                    <span>
                      Обработано: <strong className="num">{runDetail.processed_sessions}</strong> из{" "}
                      <strong className="num">{runDetail.total_sessions}</strong>
                    </span>
                    <strong className="num">{runDetail.progress_pct.toFixed(1)} %</strong>
                  </div>
                  <div className="progress" role="progressbar" aria-valuenow={runDetail.progress_pct} aria-valuemin={0} aria-valuemax={100}>
                    <div
                      className={`progress__bar ${runDetail.status === "completed" ? "progress__bar--success" : ""}`}
                      style={{ inlineSize: `${runDetail.progress_pct}%` }}
                    />
                  </div>
                  {runDetail.error && <ErrorBanner title="Ошибка worker при воспроизведении" message={runDetail.error} />}
                </div>
              </section>

              {metrics && (
                <div className="kpi-grid">
                  <div className="kpi-card kpi-card--success">
                    <div className="kpi-card__top">
                      <span>Recall — Строгий (0,5 % / обе)</span>
                      <CheckCircle2 size={15} style={{ color: "var(--success)" }} aria-hidden="true" />
                    </div>
                    <div className="kpi-card__value">{formatPercent(metrics.recall_strict, 1)}</div>
                    <div className="kpi-card__meta">
                      Поймано атак: <strong>{metrics.attacks_detected_strict}</strong> / {metrics.attacks_processed}{" "}
                      (всего в очереди: {metrics.attacks_total})
                    </div>
                  </div>

                  <div className="kpi-card">
                    <div className="kpi-card__top">
                      <span>Recall — Чувствительный (1 %)</span>
                    </div>
                    <div className="kpi-card__value">{formatPercent(metrics.recall_sensitive, 1)}</div>
                    <div className="kpi-card__meta">
                      High + Medium: <strong>{metrics.attacks_detected_sensitive}</strong> / {metrics.attacks_processed}
                    </div>
                  </div>

                  <div className={`kpi-card ${metrics.background.false_positives_strict > 0 ? "kpi-card--warning" : ""}`}>
                    <div className="kpi-card__top">
                      <span>Ложные на фоне own</span>
                    </div>
                    <div className="kpi-card__value">
                      {metrics.background.false_positives_strict} / {metrics.background.processed}
                    </div>
                    <div className="kpi-card__meta">
                      FPR (строгий): {formatPercent(metrics.background.fpr_strict, 2)} · чувств.:{" "}
                      {metrics.background.false_positives_sensitive}
                    </div>
                  </div>

                  <div className={`kpi-card ${metrics.control_inept.false_positives_strict > 0 ? "kpi-card--warning" : ""}`}>
                    <div className="kpi-card__top">
                      <span>Контрольный inept-user</span>
                    </div>
                    <div className="kpi-card__value">
                      {metrics.control_inept.false_positives_strict} / {metrics.control_inept.processed}
                    </div>
                    <div className="kpi-card__meta">
                      Ошибающийся легитимный пользователь (строгий FPR:{" "}
                      {formatPercent(metrics.control_inept.fpr_strict, 1)})
                    </div>
                  </div>
                </div>
              )}

              {metrics && metrics.by_family.length > 0 && (
                <section className="card">
                  <div className="card__header">
                    <div className="card__title">Результаты по семействам сценариев</div>
                  </div>
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Семейство</th>
                          <th>Тип</th>
                          <th>Обработано</th>
                          <th>Строгий (high)</th>
                          <th>Чувств. (1 %)</th>
                        </tr>
                      </thead>
                      <tbody>
                        {metrics.by_family.map((fam) => (
                          <tr key={fam.family}>
                            <td className="mono" style={{ fontWeight: 500 }}>
                              {fam.family}
                            </td>
                            <td>
                              {fam.is_attack ? (
                                <span className="badge badge--danger">Атака</span>
                              ) : (
                                <span className="badge badge--ok">Контроль</span>
                              )}
                            </td>
                            <td className="num">
                              {fam.processed} / {fam.total}
                            </td>
                            <td className="num">
                              <strong>{fam.detected_strict}</strong> ({formatPercent(fam.rate_strict, 0)})
                            </td>
                            <td className="num">
                              {fam.detected_sensitive} ({formatPercent(fam.rate_sensitive, 0)})
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </section>
              )}

              <div className={`master-detail ${selectedItem ? "has-detail" : ""}`}>
                <section className="card">
                  <div className="card__header">
                    <div className="card__title">Лента сессий ({runDetail.items.length})</div>
                    <div className="row">
                      <div className="segmented" role="group" aria-label="Фильтр ленты Replay">
                        <button
                          type="button"
                          className={`segmented__btn ${itemStatusFilter === "all" ? "is-active" : ""}`}
                          onClick={() => setItemStatusFilter("all")}
                        >
                          Все
                        </button>
                        <button
                          type="button"
                          className={`segmented__btn ${itemStatusFilter === "scored" ? "is-active" : ""}`}
                          onClick={() => setItemStatusFilter("scored")}
                        >
                          Оценённые
                        </button>
                        <button
                          type="button"
                          className={`segmented__btn ${itemStatusFilter === "pending" ? "is-active" : ""}`}
                          onClick={() => setItemStatusFilter("pending")}
                        >
                          В очереди
                        </button>
                      </div>
                      <label className="checkbox-row">
                        <input
                          type="checkbox"
                          checked={onlyAlerts}
                          onChange={(e) => setOnlyAlerts(e.target.checked)}
                        />
                        <span>Только тревоги</span>
                      </label>
                    </div>
                  </div>

                  <div
                    className="table-wrap table-wrap--scroll"
                    role="region"
                    aria-label="Лента сессий Replay"
                    tabIndex={0}
                  >
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>#</th>
                          <th>Источник / Сценарий</th>
                          <th>Субъект</th>
                          <th>Вердикт</th>
                        </tr>
                      </thead>
                      <tbody>
                        {runDetail.items.map((item) => (
                          <tr
                            key={item.id}
                            className={`is-clickable deferred-row ${selectedItem?.id === item.id ? "is-selected" : ""}`}
                            onClick={() => setSelectedItem(item)}
                          >
                            <td className="mono num">{item.seq_no}</td>
                            <td>
                              <div className="row" style={{ gap: "6px" }}>
                                {item.is_attack ? (
                                  <span className="badge badge--danger">Атака</span>
                                ) : item.dataset === "own" ? (
                                  <span className="badge">Фон own</span>
                                ) : (
                                  <span className="badge badge--ok">Контроль</span>
                                )}
                                <span className="mono cell-trunc" style={{ fontSize: "var(--text-xs)" }}>
                                  {item.scenario_name ?? item.session_id.slice(0, 12)}
                                </span>
                              </div>
                            </td>
                            <td>
                              <div className="cell-trunc" style={{ fontSize: "var(--text-xs)" }}>
                                {item.actor_key}
                              </div>
                              <div style={{ fontSize: "0.7rem", color: "var(--text-muted)" }} className="num">
                                {item.events} соб. · {formatDuration(item.duration_seconds)}
                              </div>
                            </td>
                            <td>
                              {item.status === "pending" ? (
                                <span className="badge">Ожидает</span>
                              ) : item.status === "skipped" ? (
                                <span className="badge">Пропущена</span>
                              ) : (
                                <PriorityBadge priority={item.priority} />
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </section>

                {selectedItem && (
                  <aside className="inspector" aria-label="Объяснение сессии Replay">
                    <div className="inspector__head">
                      <div style={{ minInlineSize: 0 }}>
                        <div className="row" style={{ marginBlockEnd: "4px" }}>
                          <span className="mono" style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
                            Шаг #{selectedItem.seq_no}
                          </span>
                          {selectedItem.is_attack ? (
                            <span className="badge badge--danger">Эталон: Атака</span>
                          ) : (
                            <span className="badge badge--ok">Эталон: Норма</span>
                          )}
                        </div>
                        <div style={{ fontWeight: 600, overflowWrap: "anywhere" }}>
                          {selectedItem.scenario_name ?? selectedItem.actor_key}
                        </div>
                      </div>
                      <button
                        type="button"
                        className="btn btn--ghost btn--icon"
                        onClick={() => setSelectedItem(null)}
                        aria-label="Закрыть объяснение Replay"
                      >
                        <X size={16} aria-hidden="true" />
                      </button>
                    </div>
                    <div className="inspector__body">
                      {selectedItem.status === "pending" ? (
                        <div className="banner banner--info">
                          <div className="banner__text">
                            Сессия ещё в очереди. Нажмите «Шаг +1» или «Продолжить», чтобы оценить её связкой моделей.
                          </div>
                        </div>
                      ) : (
                        <SessionXRay score={selectedItem.score} compact />
                      )}
                    </div>
                  </aside>
                )}
              </div>
            </>
          )}
        </div>
      </div>

      <DialogModal
        open={confirmDelete !== null}
        title="Сбросить и удалить прогон Replay?"
        onClose={() => setConfirmDelete(null)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setConfirmDelete(null)} disabled={actionBusy}>
              Отмена
            </button>
            <button type="button" className="btn btn--danger" onClick={() => void handleDelete()} disabled={actionBusy}>
              {actionBusy ? "Удаление…" : "Удалить прогон"}
            </button>
          </>
        }
      >
        <p style={{ fontSize: "var(--text-sm)" }}>
          Прогон <strong>#{confirmDelete}</strong> и все его элементы будут удалены из таблиц{" "}
          <code>replay_runs</code> и <code>replay_items</code>. Боевые данные не затрагиваются.
        </p>
      </DialogModal>
    </div>
  );
}
