import { useCallback, useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { ChevronLeft, ChevronRight, RotateCcw, Search } from "lucide-react";
import { ApiError, api } from "../api/client";
import type { SessionListItem } from "../api/types";
import { usePreferences } from "../context/PreferencesContext";
import { useAutoRefresh } from "../hooks/useAutoRefresh";
import {
  DATASET_LABELS,
  defaultPrincipalLabel,
  formatDuration,
  formatInt,
  formatScore,
  formatTimeShort,
} from "../utils/format";
import { PriorityBadge, StatusBadge } from "../components/Badges";
import { EmptyState, ErrorBanner, LoadingBlock } from "../components/StateBlocks";

export function SessionsPage() {
  const { timeZone, autoRefreshSeconds } = usePreferences();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const dataset = searchParams.get("dataset") ?? "own";
  const actor = searchParams.get("actor") ?? "";
  const priority = searchParams.get("priority") ?? "";
  const thresholdTier = searchParams.get("threshold_tier") ?? "";
  const r3Only = searchParams.get("r3_only") === "true";
  const hasIncident = searchParams.get("has_incident") ?? "";
  const endReason = searchParams.get("end_reason") ?? "";

  const [draftActor, setDraftActor] = useState(actor);
  const [items, setItems] = useState<SessionListItem[]>([]);
  const [cursorStack, setCursorStack] = useState<Array<string | undefined>>([undefined]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);

  const currentCursor = cursorStack[cursorStack.length - 1];

  useAutoRefresh({
    intervalSeconds: autoRefreshSeconds,
    paused: Boolean(currentCursor),
    onTick: () => setRefreshTick((t) => t + 1),
  });

  useEffect(() => {
    setDraftActor(actor);
  }, [actor]);

  const updateFilter = useCallback(
    (patch: Record<string, string>) => {
      const next = new URLSearchParams(searchParams);
      for (const [k, v] of Object.entries(patch)) {
        if (!v) next.delete(k);
        else next.set(k, v);
      }
      setCursorStack([undefined]);
      setSearchParams(next);
    },
    [searchParams, setSearchParams],
  );

  const resetFilters = () => {
    setCursorStack([undefined]);
    setSearchParams({ dataset: "own" });
  };

  useEffect(() => {
    const ac = new AbortController();
    if (items.length === 0) setLoading(true);
    setError(null);

    void api
      .listSessions(
        {
          dataset,
          actor: actor || undefined,
          priority: priority || undefined,
          threshold_tier: thresholdTier || undefined,
          r3_only: r3Only || undefined,
          has_incident: hasIncident === "true" ? true : hasIncident === "false" ? false : undefined,
          end_reason: endReason || undefined,
          limit: 50,
          cursor: currentCursor,
        },
        ac.signal,
      )
      .then((res) => {
        setItems(res.items);
        setHasMore(res.has_more);
        setNextCursor(res.next_cursor);
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setError(err instanceof ApiError ? err.detail : "Не удалось загрузить сессии.");
      })
      .finally(() => setLoading(false));

    return () => ac.abort();
  }, [dataset, actor, priority, thresholdTier, r3Only, hasIncident, endReason, currentCursor, refreshTick]);

  return (
    <div className="stack-md">
      <div className="page-head">
        <div>
          <h1 className="page-head__title">Сессии CloudTrail</h1>
          <p className="page-head__desc">
            Оценки связки из трёх моделей (LSTM-AE, Марков-1, правила R1–R3). Кликните на любую сессию, чтобы открыть её рентген.
          </p>
        </div>
      </div>

      <form
        className="filter-bar"
        onSubmit={(e) => {
          e.preventDefault();
          updateFilter({ actor: draftActor.trim() });
        }}
      >
        <label className="field" style={{ maxInlineSize: "190px" }}>
          <span className="field__label">Набор данных</span>
          <select
            className="select"
            value={dataset}
            onChange={(e) => updateFilter({ dataset: e.target.value })}
          >
            <option value="own">{DATASET_LABELS.own}</option>
            <option value="synthetic">{DATASET_LABELS.synthetic}</option>
            <option value="flaws">{DATASET_LABELS.flaws}</option>
          </select>
        </label>

        <label className="field">
          <span className="field__label">Субъект (actor_key)</span>
          <input
            className="input"
            type="text"
            value={draftActor}
            onChange={(e) => setDraftActor(e.target.value)}
            placeholder="например: auditor, builder"
          />
        </label>

        <label className="field" style={{ maxInlineSize: "155px" }}>
          <span className="field__label">Приоритет</span>
          <select
            className="select"
            value={priority}
            onChange={(e) => updateFilter({ priority: e.target.value })}
          >
            <option value="">Любой</option>
            <option value="high">Высокий</option>
            <option value="medium">Средний</option>
            <option value="low">Низкий</option>
            <option value="none">Норма (без тревоги)</option>
          </select>
        </label>

        <label className="field" style={{ maxInlineSize: "175px" }}>
          <span className="field__label">Пороговый уровень</span>
          <select
            className="select"
            value={thresholdTier}
            onChange={(e) => updateFilter({ threshold_tier: e.target.value })}
          >
            <option value="">Любой</option>
            <option value="strict_005">Строгий (0,5 %)</option>
            <option value="sensitive_01">Чувствительный (1 %)</option>
            <option value="rules_only">Правила (R1/R2)</option>
            <option value="normal">Норма</option>
          </select>
        </label>

        <label className="field" style={{ maxInlineSize: "150px" }}>
          <span className="field__label">Инцидент</span>
          <select
            className="select"
            value={hasIncident}
            onChange={(e) => updateFilter({ has_incident: e.target.value })}
          >
            <option value="">Все</option>
            <option value="true">Есть инцидент</option>
            <option value="false">Без инцидента</option>
          </select>
        </label>

        <label className="field" style={{ maxInlineSize: "140px" }}>
          <span className="field__label">Завершение</span>
          <select
            className="select"
            value={endReason}
            onChange={(e) => updateFilter({ end_reason: e.target.value })}
          >
            <option value="">Любое</option>
            <option value="gap">gap (30 мин)</option>
            <option value="cap">cap (предел)</option>
            <option value="open">open (открыта)</option>
          </select>
        </label>

        <label className="checkbox-row" style={{ marginBlockEnd: "6px" }}>
          <input
            type="checkbox"
            checked={r3Only}
            onChange={(e) => updateFilter({ r3_only: e.target.checked ? "true" : "" })}
          />
          <span>Только одиночное R3</span>
        </label>

        <div className="row" style={{ marginBlockEnd: "1px" }}>
          <button
            type="submit"
            className="btn btn--primary"
            title="Применить поиск по полю «Субъект» (Enter)"
          >
            <Search size={14} aria-hidden="true" />
            Найти
          </button>
          <button type="button" className="btn btn--ghost" onClick={resetFilters} title="Сбросить фильтры">
            <RotateCcw size={14} aria-hidden="true" />
          </button>
        </div>
      </form>

      {error && <ErrorBanner message={error} />}

      <section className="card">
        <div className="card__header">
          <div className="row">
            <span className="card__title">Сессии ({items.length})</span>
            <span className="badge">Стр. {cursorStack.length}</span>
          </div>
          <div className="row">
            <button
              type="button"
              className="btn btn--sm"
              disabled={cursorStack.length <= 1 || loading}
              onClick={() => setCursorStack((s) => s.slice(0, -1))}
            >
              <ChevronLeft size={14} aria-hidden="true" />
              Назад
            </button>
            <button
              type="button"
              className="btn btn--sm"
              disabled={!hasMore || !nextCursor || loading}
              onClick={() => nextCursor && setCursorStack((s) => [...s, nextCursor])}
            >
              Вперёд
              <ChevronRight size={14} aria-hidden="true" />
            </button>
          </div>
        </div>

        {loading ? (
          <LoadingBlock />
        ) : items.length === 0 ? (
          <EmptyState title="Сессий не найдено" description="Попробуйте изменить фильтры." />
        ) : (
          <div
            className="table-wrap table-wrap--scroll"
            role="region"
            aria-label="Таблица сессий CloudTrail"
            tabIndex={0}
          >
            <table className="data-table">
              <thead>
                <tr>
                  <th>Начало ({timeZone === "utc" ? "UTC" : "Лок."})</th>
                  <th>Субъект (actor_key)</th>
                  <th>Соб. / Длит.</th>
                  <th>Приоритет</th>
                  <th className="col-hide-narrow">LSTM-AE</th>
                  <th className="col-hide-narrow">Марков-1</th>
                  <th className="col-hide-narrow">R1 / R2 / R3</th>
                  <th>Инцидент</th>
                </tr>
              </thead>
              <tbody>
                {items.map((s) => (
                  <tr
                    key={s.session_id}
                    className="is-clickable deferred-row"
                    onClick={() => navigate(`/sessions/${encodeURIComponent(s.session_id)}`)}
                  >
                    <td className="mono num" style={{ fontSize: "var(--text-xs)", whiteSpace: "nowrap" }}>
                      {formatTimeShort(s.started_at, timeZone)}
                    </td>
                    <td>
                      <div className="cell-trunc" title={s.actor_key} style={{ fontWeight: 600 }}>
                        {s.actor_display_name ?? defaultPrincipalLabel(s.actor_key)}
                      </div>
                      <div style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }} className="mono">
                        {s.session_id.slice(0, 12)}… · {s.end_reason}
                      </div>
                    </td>
                    <td className="num" style={{ fontSize: "var(--text-xs)", whiteSpace: "nowrap" }}>
                      <strong>{formatInt(s.events)}</strong> · {formatDuration(s.duration_seconds)}
                    </td>
                    <td>
                      {s.score ? (
                        s.score.skipped_empty ? (
                          <span className="badge">Пропущена</span>
                        ) : (
                          <PriorityBadge priority={s.score.priority} />
                        )
                      ) : (
                        <span className="badge">Не оценена</span>
                      )}
                    </td>
                    <td
                      className="col-hide-narrow mono num"
                      style={{
                        fontSize: "var(--text-xs)",
                        color: s.score?.lstm_alert_005
                          ? "var(--danger)"
                          : s.score?.lstm_alert_01
                            ? "var(--warning)"
                            : "var(--text-secondary)",
                      }}
                    >
                      {formatScore(s.score?.lstm_mean, 4)}
                    </td>
                    <td
                      className="col-hide-narrow mono num"
                      style={{
                        fontSize: "var(--text-xs)",
                        color: s.score?.markov_alert_005
                          ? "var(--danger)"
                          : s.score?.markov_alert_01
                            ? "var(--warning)"
                            : "var(--text-secondary)",
                      }}
                    >
                      {formatScore(s.score?.markov_mean, 4)}
                    </td>
                    <td className="col-hide-narrow mono num" style={{ fontSize: "var(--text-xs)" }}>
                      {s.score ? `${s.score.r1_count} / ${s.score.r2_count} / ${s.score.r3_count}` : "—"}
                    </td>
                    <td>
                      {s.incident ? (
                        <StatusBadge status={s.incident.status} />
                      ) : (
                        <span style={{ color: "var(--text-muted)", fontSize: "var(--text-xs)" }}>—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
