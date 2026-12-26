import { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft, ExternalLink, Flame, ListFilter, Users } from "lucide-react";
import { ApiError, api } from "../api/client";
import type { EventRow, SessionDetailResponse } from "../api/types";
import { usePreferences } from "../context/PreferencesContext";
import {
  canonicalPrincipal,
  defaultPrincipalLabel,
  formatDateTime,
  formatDuration,
  formatInt,
  formatTimeShort,
} from "../utils/format";
import { PriorityBadge, StatusBadge } from "../components/Badges";
import { SessionXRay } from "../components/SessionXRay";
import { CopyText, ErrorBanner, LoadingBlock } from "../components/StateBlocks";

export function SessionDetailPage() {
  const { sessionId } = useParams<{ sessionId: string }>();
  const { timeZone } = usePreferences();

  const [data, setData] = useState<SessionDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [onlyFiltered, setOnlyFiltered] = useState(false);
  const [highlightedEventId, setHighlightedEventId] = useState<string | null>(null);

  useEffect(() => {
    if (!sessionId) return;
    const ac = new AbortController();
    setLoading(true);
    setError(null);
    void api
      .getSession(sessionId, 500, ac.signal)
      .then((res) => setData(res))
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setError(err instanceof ApiError ? err.detail : "Не удалось загрузить карточку сессии.");
      })
      .finally(() => setLoading(false));
    return () => ac.abort();
  }, [sessionId]);

  const peakEventIds = useMemo(() => {
    const ids = new Set<string>();
    const wins = data?.score?.windows?.windows ?? [];
    for (const w of wins) {
      if (w.max_event_id) ids.add(w.max_event_id);
    }
    return ids;
  }, [data]);

  const handleJumpToEvent = (eventId: string) => {
    setHighlightedEventId(eventId);
    const el = document.getElementById(`timeline-ev-${eventId}`);
    if (el) {
      el.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  };

  if (loading) return <LoadingBlock text="Загрузка рентгена сессии и таймлайна…" />;
  if (error || !data) {
    return (
      <div className="stack-md">
        <Link to="/sessions" className="btn btn--sm" style={{ alignSelf: "flex-start" }}>
          <ArrowLeft size={14} aria-hidden="true" /> К списку сессий
        </Link>
        <ErrorBanner message={error ?? "Сессия не найдена."} />
      </div>
    );
  }

  const visibleEvents: EventRow[] = onlyFiltered
    ? data.events.filter((ev) => ev.in_filtered_sequence)
    : data.events;

  return (
    <div className="stack-md">
      <div className="page-head">
        <div className="stack-sm">
          <div className="row">
            <Link to="/sessions" className="btn btn--sm btn--ghost">
              <ArrowLeft size={14} aria-hidden="true" />
              Сессии
            </Link>
            <PriorityBadge priority={data.score?.priority} />
            {data.incident && (
              <Link to={`/incidents?selected=${data.incident.id}`}>
                <StatusBadge status={data.incident.status} />
              </Link>
            )}
          </div>
          <h1 className="page-head__title">
            {data.actor_display_name ?? defaultPrincipalLabel(data.actor_key)}
          </h1>
          <div className="mono" style={{ fontSize: "var(--text-xs)", color: "var(--text-secondary)", overflowWrap: "anywhere" }}>
            {data.actor_key}
          </div>
          <div className="row" style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
            <span>
              ID: <CopyText value={data.session_id} truncateHead={16} />
            </span>
            <span>· Набор: {data.dataset}</span>
            <span>
              · {formatDateTime(data.started_at, timeZone)} — {formatDateTime(data.ended_at, timeZone)} (
              {formatDuration(data.duration_seconds)})
            </span>
            <span>
              · Событий: <strong className="num">{formatInt(data.events_count)}</strong> ({data.end_reason})
            </span>
          </div>
        </div>

        <div className="row">
          <Link
            to={`/actors?selected=${encodeURIComponent(canonicalPrincipal(data.actor_key))}`}
            className="btn btn--sm"
          >
            <Users size={13} aria-hidden="true" />
            Профиль субъекта
          </Link>
          <Link
            to={`/events?dataset=${encodeURIComponent(data.dataset)}&session_id=${encodeURIComponent(data.session_id)}`}
            className="btn btn--sm"
          >
            Открыть в журнале событий
            <ExternalLink size={13} aria-hidden="true" />
          </Link>
        </div>
      </div>

      {data.human_task && (
        <div className="banner banner--info">
          <div>
            <div className="banner__title">
              Человеческое задание бота: {data.human_task.task_id} ({data.human_task.card_id ?? "без карточки"})
            </div>
            <div className="banner__text">
              Окно: {formatDateTime(data.human_task.window_start, timeZone)} —{" "}
              {formatDateTime(data.human_task.window_end, timeZone)} · Итог: {data.human_task.outcome ?? "—"}
            </div>
          </div>
        </div>
      )}

      <SessionXRay score={data.score} onJumpToEvent={handleJumpToEvent} />

      <section className="card">
        <div className="card__header">
          <div>
            <div className="card__title">
              Таймлайн событий ({visibleEvents.length} из {data.events.length}
              {data.events_truncated ? "+" : ""})
            </div>
            <div className="card__subtitle">
              События, не вошедшие в последовательность варианта direct, визуально приглушены. Пик ошибки окна отмечен значком.
            </div>
          </div>
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={onlyFiltered}
              onChange={(e) => setOnlyFiltered(e.target.checked)}
            />
            <ListFilter size={14} aria-hidden="true" />
            <span>Только события в модели</span>
          </label>
        </div>

        <div
          className="table-wrap table-wrap--scroll"
          role="region"
          aria-label="Таймлайн событий сессии"
          tabIndex={0}
        >
          <table className="data-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Время ({timeZone === "utc" ? "UTC" : "Лок."})</th>
                <th>Токен (API)</th>
                <th>Регион</th>
                <th className="col-hide-narrow">IP / Клиент</th>
                <th>Статус</th>
              </tr>
            </thead>
            <tbody>
              {visibleEvents.map((ev, idx) => {
                const isPeak = peakEventIds.has(ev.event_id);
                const isHighlighted = highlightedEventId === ev.event_id;
                const isMuted = ev.in_filtered_sequence === false;
                return (
                  <tr
                    key={ev.event_id}
                    id={`timeline-ev-${ev.event_id}`}
                    className={`deferred-row ${isHighlighted || isPeak ? "is-peak" : ""} ${isMuted ? "is-muted" : ""}`}
                  >
                    <td className="mono num" style={{ fontSize: "var(--text-xs)", whiteSpace: "nowrap" }}>
                      {ev.seq ?? idx + 1}
                      {isPeak && (
                        <span
                          title="Пик ошибки реконструкции LSTM-AE в окне"
                          style={{ color: "var(--danger)", marginInlineStart: "4px", verticalAlign: "middle" }}
                        >
                          <Flame size={13} aria-label="Пик ошибки" />
                        </span>
                      )}
                    </td>
                    <td className="mono num" style={{ fontSize: "var(--text-xs)", whiteSpace: "nowrap" }}>
                      {formatTimeShort(ev.event_time, timeZone)}
                    </td>
                    <td>
                      <div className="mono" style={{ fontSize: "var(--text-xs)", fontWeight: isPeak ? 650 : 500 }}>
                        {ev.token}
                      </div>
                      {ev.invoked_by && (
                        <div style={{ fontSize: "0.7rem", color: "var(--text-muted)" }}>
                          via {ev.invoked_by}
                        </div>
                      )}
                    </td>
                    <td className="mono" style={{ fontSize: "var(--text-xs)" }}>
                      {ev.aws_region ?? "—"}
                    </td>
                    <td className="col-hide-narrow" style={{ fontSize: "var(--text-xs)" }}>
                      <div className="mono cell-trunc" title={ev.source_ip ?? ""}>
                        {ev.source_ip ?? "—"}
                      </div>
                      <div className="cell-trunc" style={{ color: "var(--text-muted)" }} title={ev.user_agent ?? ""}>
                        {ev.user_agent ?? "—"}
                      </div>
                    </td>
                    <td>
                      <div className="row">
                        {ev.error_code ? (
                          <span className="badge badge--danger" title={ev.error_code}>
                            {ev.error_class ?? ev.error_code}
                          </span>
                        ) : ev.read_only === false ? (
                          <span className="badge badge--warning">write</span>
                        ) : (
                          <span className="badge badge--ok">read</span>
                        )}
                        {isMuted && <span className="badge">вне direct</span>}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
