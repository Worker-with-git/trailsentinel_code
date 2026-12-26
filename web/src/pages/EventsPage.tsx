import { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ChevronLeft, ChevronRight, ExternalLink, Filter, RotateCcw, X } from "lucide-react";
import { ApiError, api } from "../api/client";
import type { EventDetail, EventRow } from "../api/types";
import { usePreferences } from "../context/PreferencesContext";
import { useAutoRefresh } from "../hooks/useAutoRefresh";
import { DATASET_LABELS, formatDateTime, formatTimeShort } from "../utils/format";
import { CopyText, EmptyState, ErrorBanner, LoadingBlock } from "../components/StateBlocks";

export function EventsPage() {
  const { timeZone, autoRefreshSeconds } = usePreferences();
  const [searchParams, setSearchParams] = useSearchParams();

  const dataset = searchParams.get("dataset") ?? "own";
  const actor = searchParams.get("actor") ?? "";
  const token = searchParams.get("token") ?? "";
  const awsRegion = searchParams.get("aws_region") ?? "";
  const hasError = searchParams.get("has_error") ?? "";
  const readOnly = searchParams.get("read_only") ?? "";
  const sessionId = searchParams.get("session_id") ?? "";
  const fromTime = searchParams.get("from_time") ?? "";
  const toTime = searchParams.get("to_time") ?? "";

  const [draftActor, setDraftActor] = useState(actor);
  const [draftToken, setDraftToken] = useState(token);
  const [draftSession, setDraftSession] = useState(sessionId);

  const [items, setItems] = useState<EventRow[]>([]);
  const [cursorStack, setCursorStack] = useState<Array<string | undefined>>([undefined]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [selectedKey, setSelectedKey] = useState<{ dataset: string; eventId: string } | null>(null);
  const [detail, setDetail] = useState<EventDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);

  const currentCursor = cursorStack[cursorStack.length - 1];

  useAutoRefresh({
    intervalSeconds: autoRefreshSeconds,
    paused: Boolean(currentCursor),
    onTick: () => setRefreshTick((t) => t + 1),
  });

  useEffect(() => {
    setDraftActor(actor);
    setDraftToken(token);
    setDraftSession(sessionId);
  }, [actor, token, sessionId]);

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
      .listEvents(
        {
          dataset,
          actor: actor || undefined,
          token: token || undefined,
          aws_region: awsRegion || undefined,
          has_error: hasError === "true" ? true : hasError === "false" ? false : undefined,
          read_only: readOnly === "true" ? true : readOnly === "false" ? false : undefined,
          session_id: sessionId || undefined,
          from_time: fromTime || undefined,
          to_time: toTime || undefined,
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
        setError(err instanceof ApiError ? err.detail : "Не удалось загрузить события.");
      })
      .finally(() => setLoading(false));

    return () => ac.abort();
  }, [dataset, actor, token, awsRegion, hasError, readOnly, sessionId, fromTime, toTime, currentCursor, refreshTick]);

  useEffect(() => {
    if (!selectedKey) {
      setDetail(null);
      setDetailError(null);
      return;
    }
    const ac = new AbortController();
    setDetailLoading(true);
    setDetailError(null);
    void api
      .getEvent(selectedKey.dataset, selectedKey.eventId, ac.signal)
      .then((res) => setDetail(res))
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setDetailError(err instanceof ApiError ? err.detail : "Не удалось загрузить детали события.");
      })
      .finally(() => setDetailLoading(false));

    return () => ac.abort();
  }, [selectedKey]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (e.key === "Escape") {
        setSelectedKey(null);
        return;
      }
      if ((e.key === "j" || e.key === "k") && items.length > 0) {
        e.preventDefault();
        const curIdx = selectedKey
          ? items.findIndex((it) => it.event_id === selectedKey.eventId && it.dataset === selectedKey.dataset)
          : -1;
        const nextIdx =
          e.key === "j"
            ? Math.min(items.length - 1, curIdx + 1)
            : Math.max(0, curIdx <= 0 ? 0 : curIdx - 1);
        const target = items[nextIdx];
        if (target) {
          setSelectedKey({ dataset: target.dataset, eventId: target.event_id });
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [items, selectedKey]);

  const applySearchForm = (e: React.FormEvent) => {
    e.preventDefault();
    updateFilter({
      actor: draftActor.trim(),
      token: draftToken.trim(),
      session_id: draftSession.trim(),
    });
  };

  return (
    <div className="stack-md">
      <div className="page-head">
        <div>
          <h1 className="page-head__title">События CloudTrail</h1>
          <p className="page-head__desc">
            Индексный поиск с keyset-пагинацией по 1,3 млн записей без тяжёлых полных подсчётов. Клавиши{" "}
            <kbd className="kbd">j</kbd> / <kbd className="kbd">k</kbd> и <kbd className="kbd">Esc</kbd>.
          </p>
        </div>
      </div>

      <form className="filter-bar" onSubmit={applySearchForm}>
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
          <span className="field__label">Субъект / роль / ARN</span>
          <input
            className="input"
            type="text"
            value={draftActor}
            onChange={(e) => setDraftActor(e.target.value)}
            placeholder="например: auditor, admin-cli"
          />
        </label>

        <label className="field">
          <span className="field__label">Токен (service:event)</span>
          <input
            className="input mono"
            type="text"
            value={draftToken}
            onChange={(e) => setDraftToken(e.target.value)}
            placeholder="iam.amazonaws.com:ListUsers"
          />
        </label>

        <label className="field" style={{ maxInlineSize: "150px" }}>
          <span className="field__label">Регион</span>
          <select
            className="select"
            value={awsRegion}
            onChange={(e) => updateFilter({ aws_region: e.target.value })}
          >
            <option value="">Любой</option>
            <option value="us-east-2">us-east-2</option>
            <option value="us-east-1">us-east-1</option>
          </select>
        </label>

        <label className="field" style={{ maxInlineSize: "145px" }}>
          <span className="field__label">Ошибки</span>
          <select
            className="select"
            value={hasError}
            onChange={(e) => updateFilter({ has_error: e.target.value })}
          >
            <option value="">Все</option>
            <option value="true">Только с ошибкой</option>
            <option value="false">Без ошибок</option>
          </select>
        </label>

        <label className="field" style={{ maxInlineSize: "150px" }}>
          <span className="field__label">Тип вызова</span>
          <select
            className="select"
            value={readOnly}
            onChange={(e) => updateFilter({ read_only: e.target.value })}
          >
            <option value="">Все</option>
            <option value="false">Изменяющие</option>
            <option value="true">Только чтение</option>
          </select>
        </label>

        <label className="field" style={{ maxInlineSize: "190px" }}>
          <span className="field__label">ID сессии</span>
          <input
            className="input mono"
            type="text"
            value={draftSession}
            onChange={(e) => setDraftSession(e.target.value)}
            placeholder="точное совпадение"
          />
        </label>

        <div className="row" style={{ marginBlockEnd: "1px" }}>
          <button type="submit" className="btn btn--primary">
            <Filter size={14} aria-hidden="true" />
            Применить
          </button>
          <button type="button" className="btn btn--ghost" onClick={resetFilters} title="Сбросить фильтры">
            <RotateCcw size={14} aria-hidden="true" />
          </button>
        </div>
      </form>

      {error && <ErrorBanner message={error} />}

      <div className={`master-detail ${selectedKey ? "has-detail" : ""}`}>
        <section className="card">
          <div className="card__header">
            <div className="row">
              <span className="card__title">Результаты ({items.length})</span>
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
            <EmptyState
              title="Событий не найдено"
              description="Измените набор данных или ослабьте фильтры поиска."
            />
          ) : (
            <div
              className="table-wrap table-wrap--scroll"
              role="region"
              aria-label="Таблица событий CloudTrail"
              tabIndex={0}
            >
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Время ({timeZone === "utc" ? "UTC" : "Лок."})</th>
                    <th>Токен (API)</th>
                    <th>Субъект</th>
                    <th className="col-hide-narrow">Регион</th>
                    <th>Статус</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((ev) => {
                    const isSelected =
                      selectedKey?.eventId === ev.event_id && selectedKey?.dataset === ev.dataset;
                    return (
                      <tr
                        key={`${ev.dataset}:${ev.event_id}`}
                        className={`is-clickable deferred-row ${isSelected ? "is-selected" : ""}`}
                        onClick={() => setSelectedKey({ dataset: ev.dataset, eventId: ev.event_id })}
                      >
                        <td className="mono num" style={{ fontSize: "var(--text-xs)", whiteSpace: "nowrap" }}>
                          {formatTimeShort(ev.event_time, timeZone)}
                        </td>
                        <td>
                          <div className="cell-trunc mono" title={ev.token} style={{ fontSize: "var(--text-xs)" }}>
                            {ev.token}
                          </div>
                        </td>
                        <td>
                          <div
                            className="cell-trunc"
                            title={ev.role_name ?? ev.identity_arn ?? ""}
                            style={{ fontSize: "var(--text-xs)" }}
                          >
                            {ev.role_name ?? ev.identity_arn ?? ev.identity_type ?? "—"}
                          </div>
                        </td>
                        <td className="col-hide-narrow mono" style={{ fontSize: "var(--text-xs)", whiteSpace: "nowrap" }}>
                          {ev.aws_region ?? "—"}
                        </td>
                        <td>
                          {ev.error_code ? (
                            <span className="badge badge--danger" title={ev.error_code}>
                              {ev.error_class ?? ev.error_code}
                            </span>
                          ) : ev.read_only === false ? (
                            <span className="badge badge--warning">write</span>
                          ) : (
                            <span className="badge badge--ok">ok</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {selectedKey && (
          <aside className="inspector" aria-label="Карточка события CloudTrail">
            <div className="inspector__head">
              <div style={{ minInlineSize: 0 }}>
                <div style={{ fontWeight: 600, fontSize: "var(--text-base)" }} className="mono">
                  {detail?.token ?? "Загрузка события…"}
                </div>
                <div style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
                  {detail ? formatDateTime(detail.event_time, timeZone) : selectedKey.eventId}
                </div>
              </div>
              <button
                type="button"
                className="btn btn--ghost btn--icon"
                onClick={() => setSelectedKey(null)}
                aria-label="Закрыть инспектор события"
              >
                <X size={16} aria-hidden="true" />
              </button>
            </div>

            <div className="inspector__body">
              {detailLoading ? (
                <LoadingBlock text="Загрузка полной записи события…" />
              ) : detailError ? (
                <ErrorBanner message={detailError} />
              ) : detail ? (
                <>
                  {detail.session_id && (
                    <div className="row row--between">
                      <span style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>Сессия</span>
                      <Link
                        to={`/sessions/${encodeURIComponent(detail.session_id)}`}
                        className="btn btn--sm btn--primary"
                      >
                        Открыть рентген сессии
                        <ExternalLink size={12} aria-hidden="true" />
                      </Link>
                    </div>
                  )}

                  {detail.error_code && (
                    <div className="banner banner--danger">
                      <div>
                        <div className="banner__title">
                          Ошибка: {detail.error_code} ({detail.error_class ?? "unknown"})
                        </div>
                        {detail.error_message && <div className="banner__text">{detail.error_message}</div>}
                      </div>
                    </div>
                  )}

                  <div className="kv-grid">
                    <div className="kv-item">
                      <span className="kv-item__k">Event ID</span>
                      <CopyText value={detail.event_id} truncateHead={18} />
                    </div>
                    <div className="kv-item">
                      <span className="kv-item__k">Регион / readOnly</span>
                      <span className="kv-item__v mono">
                        {detail.aws_region ?? "—"} ·{" "}
                        {detail.read_only === null ? "unknown" : detail.read_only ? "true" : "false"}
                      </span>
                    </div>
                    <div className="kv-item">
                      <span className="kv-item__k">Роль / Тип субъекта</span>
                      <span className="kv-item__v">
                        {detail.role_name ?? "—"} ({detail.identity_type ?? "—"})
                      </span>
                    </div>
                    <div className="kv-item">
                      <span className="kv-item__k">Source IP</span>
                      <span className="kv-item__v mono">{detail.source_ip ?? "—"}</span>
                    </div>
                    <div className="kv-item">
                      <span className="kv-item__k">Identity ARN</span>
                      <span className="kv-item__v mono" style={{ fontSize: "var(--text-xs)" }}>
                        {detail.identity_arn ?? "—"}
                      </span>
                    </div>
                    <div className="kv-item">
                      <span className="kv-item__k">User Agent</span>
                      <span className="kv-item__v mono" style={{ fontSize: "var(--text-xs)" }}>
                        {detail.user_agent ?? "—"}
                      </span>
                    </div>
                    <div className="kv-item">
                      <span className="kv-item__k">Invoked By</span>
                      <span className="kv-item__v mono">{detail.invoked_by ?? "—"}</span>
                    </div>
                    <div className="kv-item">
                      <span className="kv-item__k">Класс / фаза</span>
                      <span className="kv-item__v">
                        {detail.actor_class ?? "—"} · {detail.phase ?? "—"}
                      </span>
                    </div>
                  </div>

                  {detail.request_parameters !== null && detail.request_parameters !== undefined && (
                    <div className="stack-sm">
                      <span className="field__label">requestParameters</span>
                      <pre className="json-pre">{JSON.stringify(detail.request_parameters, null, 2)}</pre>
                    </div>
                  )}

                  <details>
                    <summary style={{ cursor: "pointer", fontSize: "var(--text-xs)", fontWeight: 600 }}>
                      Сырой JSON CloudTrail (только текст)
                    </summary>
                    <pre className="json-pre" style={{ marginBlockStart: "8px" }}>
                      {JSON.stringify(detail.raw, null, 2)}
                    </pre>
                  </details>
                </>
              ) : null}
            </div>
          </aside>
        )}
      </div>
    </div>
  );
}
