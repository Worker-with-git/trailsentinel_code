import { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  Ban,
  ChevronLeft,
  ChevronRight,
  Download,
  ExternalLink,
  Layers,
  Plus,
  RotateCcw,
  Save,
  Search,
  ShieldOff,
  Users,
  X,
} from "lucide-react";
import { ApiError, api } from "../api/client";
import type {
  IncidentDetailResponse,
  IncidentListItem,
  IncidentMode,
  IncidentsListResponse,
  LlmIncidentAnalysisItem,
  LlmSuppressionDraftResponse,
  SuppressionRuleItem,
} from "../api/types";
import { usePreferences } from "../context/PreferencesContext";
import { useAutoRefresh } from "../hooks/useAutoRefresh";
import {
  buildIncidentExportObject,
  formatIncidentMarkdown,
  triggerTextDownload,
} from "../utils/exportReport";
import {
  canonicalPrincipal,
  defaultPrincipalLabel,
  formatDateTime,
  formatInt,
  formatTimeShort,
} from "../utils/format";
import { PriorityBadge, StatusBadge, TierBadge } from "../components/Badges";
import { DialogModal } from "../components/DialogModal";
import { IncidentLlmPanel } from "../components/LlmBlocks";
import { ScoreGauge } from "../components/ScoreGauge";
import { CopyText, EmptyState, ErrorBanner, LoadingBlock } from "../components/StateBlocks";
import { SuppressionModal, type SuppressionDraftNotice } from "../components/SuppressionModal";

type ViewTab = "active" | "closed" | "suppressed" | "all" | "rules";

const TAB_STATUS_MAP: Record<Exclude<ViewTab, "rules">, string[] | undefined> = {
  active: ["open", "acknowledged"],
  closed: ["resolved", "false_positive"],
  suppressed: ["suppressed"],
  all: undefined,
};

const TRIAGE_OPTIONS: Array<{ value: "open" | "acknowledged" | "resolved" | "false_positive"; label: string }> = [
  { value: "open", label: "Открыт" },
  { value: "acknowledged", label: "В работе" },
  { value: "resolved", label: "Подтверждён" },
  { value: "false_positive", label: "Ложное (FP)" },
];

export function IncidentsPage() {
  const { timeZone, autoRefreshSeconds } = usePreferences();
  const [searchParams, setSearchParams] = useSearchParams();

  const tab = (searchParams.get("tab") as ViewTab | null) ?? "active";
  const mode = (searchParams.get("mode") as IncidentMode | null) ?? "strict";
  const grouped = searchParams.get("grouped") !== "false";
  const actor = searchParams.get("actor") ?? "";
  const offset = Math.max(0, Number(searchParams.get("offset") ?? "0") || 0);
  const selectedParam = searchParams.get("selected");
  const selectedId = selectedParam ? Number(selectedParam) || null : null;

  const [draftActor, setDraftActor] = useState(actor);
  const [listData, setListData] = useState<IncidentsListResponse | null>(null);
  const [listLoading, setListLoading] = useState(true);
  const [listError, setListError] = useState<string | null>(null);

  const [rules, setRules] = useState<SuppressionRuleItem[]>([]);
  const [rulesLoading, setRulesLoading] = useState(false);
  const [rulesError, setRulesError] = useState<string | null>(null);
  const [activeRulesOnly, setActiveRulesOnly] = useState(false);
  const [deactivateTarget, setDeactivateTarget] = useState<SuppressionRuleItem | null>(null);
  const [deactivating, setDeactivating] = useState(false);

  const [detail, setDetail] = useState<IncidentDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [noteDraft, setNoteDraft] = useState("");
  const [savingTriage, setSavingTriage] = useState(false);
  const [triageBanner, setTriageBanner] = useState<string | null>(null);

  const [supModalOpen, setSupModalOpen] = useState(false);
  const [supInitialActor, setSupInitialActor] = useState("");
  const [supInitialSig, setSupInitialSig] = useState("");
  const [supInitialReason, setSupInitialReason] = useState("");
  const [supInitialDays, setSupInitialDays] = useState(30);
  const [supDraftNotice, setSupDraftNotice] = useState<SuppressionDraftNotice | null>(null);

  const [reloadTick, setReloadTick] = useState(0);
  const [silentListTick, setSilentListTick] = useState(0);
  const [latestLlmAnalysis, setLatestLlmAnalysis] = useState<LlmIncidentAnalysisItem | null>(null);
  const [exportRedacted, setExportRedacted] = useState(true);

  const noteDirty = detail !== null && noteDraft !== (detail.analyst_note ?? "");

  useAutoRefresh({
    intervalSeconds: autoRefreshSeconds,
    paused: supModalOpen || Boolean(deactivateTarget) || noteDirty,
    onTick: () => setSilentListTick((t) => t + 1),
  });

  useEffect(() => {
    setDraftActor(actor);
  }, [actor]);

  const updateParams = useCallback(
    (patch: Record<string, string | null>) => {
      const next = new URLSearchParams(searchParams);
      for (const [k, v] of Object.entries(patch)) {
        if (v === null || v === "") next.delete(k);
        else next.set(k, v);
      }
      setSearchParams(next);
    },
    [searchParams, setSearchParams],
  );

  useEffect(() => {
    if (tab === "rules") return;
    const ac = new AbortController();
    if (!listData) setListLoading(true);
    setListError(null);
    void api
      .listIncidents(
        {
          dataset: "own",
          mode,
          status: TAB_STATUS_MAP[tab],
          actor: actor || undefined,
          grouped,
          limit: 50,
          offset,
        },
        ac.signal,
      )
      .then((res) => setListData(res))
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setListError(err instanceof ApiError ? err.detail : "Не удалось загрузить инциденты.");
      })
      .finally(() => setListLoading(false));
    return () => ac.abort();
  }, [tab, mode, grouped, actor, offset, reloadTick, silentListTick]);

  useEffect(() => {
    if (tab !== "rules") return;
    const ac = new AbortController();
    setRulesLoading(true);
    setRulesError(null);
    void api
      .listSuppressions(activeRulesOnly, ac.signal)
      .then((res) => setRules(res.items))
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setRulesError(err instanceof ApiError ? err.detail : "Не удалось загрузить правила подавления.");
      })
      .finally(() => setRulesLoading(false));
    return () => ac.abort();
  }, [tab, activeRulesOnly, reloadTick]);

  useEffect(() => {
    if (!selectedId || tab === "rules") {
      setDetail(null);
      setDetailError(null);
      setTriageBanner(null);
      return;
    }
    const ac = new AbortController();
    setDetailLoading(true);
    setDetailError(null);
    setTriageBanner(null);
    void api
      .getIncident(selectedId, ac.signal)
      .then((res) => {
        setDetail(res);
        setNoteDraft(res.analyst_note ?? "");
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setDetailError(err instanceof ApiError ? err.detail : "Не удалось загрузить инцидент.");
      })
      .finally(() => setDetailLoading(false));
    return () => ac.abort();
  }, [selectedId, tab, reloadTick]);

  const items: IncidentListItem[] = listData?.items ?? [];

  useEffect(() => {
    if (tab === "rules") return;
    const onKeyDown = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (e.key === "Escape") {
        updateParams({ selected: null });
        return;
      }
      if ((e.key === "j" || e.key === "k") && items.length > 0) {
        e.preventDefault();
        const curIdx = selectedId ? items.findIndex((it) => it.id === selectedId) : -1;
        const nextIdx =
          e.key === "j"
            ? Math.min(items.length - 1, curIdx + 1)
            : Math.max(0, curIdx <= 0 ? 0 : curIdx - 1);
        const target = items[nextIdx];
        if (target) updateParams({ selected: String(target.id) });
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [items, selectedId, tab, updateParams]);

  const handleTriage = async (nextStatus?: "open" | "acknowledged" | "resolved" | "false_positive") => {
    if (!detail) return;
    setSavingTriage(true);
    setTriageBanner(null);
    try {
      const updated = await api.patchIncident(detail.id, {
        status: nextStatus,
        analyst_note: noteDraft,
      });
      setDetail(updated);
      setNoteDraft(updated.analyst_note ?? "");
      setTriageBanner("Изменения триажа сохранены.");
      setReloadTick((t) => t + 1);
    } catch (err) {
      setDetailError(err instanceof ApiError ? err.detail : "Не удалось обновить инцидент.");
    } finally {
      setSavingTriage(false);
    }
  };

  const openSuppressionFromIncident = (inc: IncidentDetailResponse) => {
    setSupInitialActor(inc.actor_key);
    setSupInitialSig(inc.signature_summary ?? "*");
    setSupInitialReason("");
    setSupInitialDays(30);
    setSupDraftNotice(null);
    setSupModalOpen(true);
  };

  const openSuppressionFromLlmDraft = (res: LlmSuppressionDraftResponse) => {
    setSupInitialActor(res.draft.actor_pattern);
    setSupInitialSig(res.draft.token_signature);
    setSupInitialReason(res.draft.reason);
    setSupInitialDays(res.draft.expires_in_days);
    setSupDraftNotice({
      shouldSuppress: res.draft.should_suppress,
      cautionNote: res.draft.caution_note,
      profile: res.profile,
      model: res.provider_model,
    });
    setSupModalOpen(true);
  };

  const handleDeactivateRule = async () => {
    if (!deactivateTarget) return;
    setDeactivating(true);
    try {
      await api.deactivateSuppression(deactivateTarget.id);
      setDeactivateTarget(null);
      setReloadTick((t) => t + 1);
    } catch (err) {
      setRulesError(err instanceof ApiError ? err.detail : "Не удалось деактивировать правило.");
    } finally {
      setDeactivating(false);
    }
  };

  const summary = listData?.summary;
  const activeCount = (summary?.by_status.open ?? 0) + (summary?.by_status.acknowledged ?? 0);
  const closedCount = (summary?.by_status.resolved ?? 0) + (summary?.by_status.false_positive ?? 0);
  const suppressedCount = summary?.by_status.suppressed ?? 0;

  return (
    <div className="stack-md">
      <div className="page-head">
        <div>
          <h1 className="page-head__title">Инциденты и воронка снижения ложных тревог</h1>
          <p className="page-head__desc">
            Переключение рабочей точки 0,5 % / 1 % без пересчёта моделей, группировка за 24 ч, триаж и правила подавления.
          </p>
        </div>

        <div className="segmented" role="group" aria-label="Рабочая точка порога тревог">
          <button
            type="button"
            className={`segmented__btn ${mode === "strict" ? "is-active" : ""}`}
            onClick={() => updateParams({ mode: "strict", offset: "0" })}
            title="Фокус на high: согласие обеих моделей (1 %) или превышение строгого порога 0,5 %"
          >
            Строгий (0,5 % / обе)
          </button>
          <button
            type="button"
            className={`segmented__btn ${mode === "sensitive" ? "is-active" : ""}`}
            onClick={() => updateParams({ mode: "sensitive", offset: "0" })}
            title="High + Medium (включая срабатывание одной модели по порогу 1 %)"
          >
            Чувствительный (1 %)
          </button>
          <button
            type="button"
            className={`segmented__btn ${mode === "all" ? "is-active" : ""}`}
            onClick={() => updateParams({ mode: "all", offset: "0" })}
            title="Все уровни, включая Low (только правила R1/R2)"
          >
            Все уровни
          </button>
        </div>
      </div>

      <div className="tabs" role="tablist" aria-label="Разделы инцидентов">
        <button
          type="button"
          role="tab"
          aria-selected={tab === "active"}
          className={`tabs__btn ${tab === "active" ? "is-active" : ""}`}
          onClick={() => updateParams({ tab: "active", offset: "0" })}
        >
          Активные
          {summary && <span className="tabs__count">{formatInt(activeCount)}</span>}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "closed"}
          className={`tabs__btn ${tab === "closed" ? "is-active" : ""}`}
          onClick={() => updateParams({ tab: "closed", offset: "0" })}
        >
          Разобранные (Закрыто / FP)
          {summary && <span className="tabs__count">{formatInt(closedCount)}</span>}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "suppressed"}
          className={`tabs__btn ${tab === "suppressed" ? "is-active" : ""}`}
          onClick={() => updateParams({ tab: "suppressed", offset: "0" })}
        >
          Подавлено
          {summary && <span className="tabs__count">{formatInt(suppressedCount)}</span>}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "all"}
          className={`tabs__btn ${tab === "all" ? "is-active" : ""}`}
          onClick={() => updateParams({ tab: "all", offset: "0" })}
        >
          Все статусы
          {summary && <span className="tabs__count">{formatInt(summary.total)}</span>}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "rules"}
          className={`tabs__btn ${tab === "rules" ? "is-active" : ""}`}
          onClick={() => updateParams({ tab: "rules", selected: null })}
        >
          <Ban size={14} aria-hidden="true" />
          Правила подавления
        </button>
      </div>

      {tab === "rules" ? (
        /* Вкладка управления правилами подавления */
        <section className="card">
          <div className="card__header">
            <div className="row">
              <span className="card__title">Правила подавления (Suppression)</span>
              <label className="checkbox-row" style={{ marginInlineStart: "12px" }}>
                <input
                  type="checkbox"
                  checked={activeRulesOnly}
                  onChange={(e) => setActiveRulesOnly(e.target.checked)}
                />
                <span>Только действующие</span>
              </label>
            </div>
            <button
              type="button"
              className="btn btn--primary btn--sm"
              onClick={() => {
                setSupInitialActor("");
                setSupInitialSig("");
                setSupInitialReason("");
                setSupInitialDays(30);
                setSupDraftNotice(null);
                setSupModalOpen(true);
              }}
            >
              <Plus size={14} aria-hidden="true" />
              Новое правило
            </button>
          </div>

          {rulesError && (
            <div className="card__body">
              <ErrorBanner message={rulesError} />
            </div>
          )}

          {rulesLoading ? (
            <LoadingBlock />
          ) : rules.length === 0 ? (
            <EmptyState
              title="Правил подавления нет"
              description="При разборе ложных срабатываний (false_positive) можно создать временное правило с обязательной причиной и сроком действия."
            />
          ) : (
            <div className="table-wrap" role="region" aria-label="Таблица правил подавления" tabIndex={0}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Субъект / Сигнатура</th>
                    <th>Причина (аудит)</th>
                    <th>Срабатываний</th>
                    <th>Действует до</th>
                    <th>Статус</th>
                    <th>Действие</th>
                  </tr>
                </thead>
                <tbody>
                  {rules.map((rule) => (
                    <tr key={rule.id}>
                      <td className="mono num">#{rule.id}</td>
                      <td>
                        <div className="mono" style={{ fontSize: "var(--text-xs)", fontWeight: 600 }}>
                          {rule.actor_pattern}
                        </div>
                        <div className="mono" style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
                          {rule.token_signature}
                        </div>
                      </td>
                      <td style={{ maxInlineSize: "280px" }}>
                        <div>{rule.reason}</div>
                        <div style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
                          Создал: {rule.created_by_username ?? "—"} · {formatTimeShort(rule.created_at, timeZone)}
                        </div>
                      </td>
                      <td className="num">{formatInt(rule.hit_count)}</td>
                      <td style={{ fontSize: "var(--text-xs)", whiteSpace: "nowrap" }}>
                        {formatDateTime(rule.expires_at, timeZone)}
                      </td>
                      <td>
                        {rule.is_effective ? (
                          <span className="badge badge--suppressed">Действует</span>
                        ) : rule.is_active ? (
                          <span className="badge">Истекло</span>
                        ) : (
                          <span className="badge">Отключено</span>
                        )}
                      </td>
                      <td>
                        {rule.is_active ? (
                          <button
                            type="button"
                            className="btn btn--danger btn--sm"
                            onClick={() => setDeactivateTarget(rule)}
                          >
                            <ShieldOff size={13} aria-hidden="true" />
                            Отключить
                          </button>
                        ) : (
                          <span style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
                            {rule.deactivated_by_username ?? "—"}
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      ) : (
        /* Вкладки списка инцидентов + инспектор справа */
        <>
          <form
            className="filter-bar"
            onSubmit={(e) => {
              e.preventDefault();
              updateParams({ actor: draftActor.trim() || null, offset: "0" });
            }}
          >
            <label className="field">
              <span className="field__label">Субъект (actor_key)</span>
              <input
                className="input"
                type="text"
                value={draftActor}
                onChange={(e) => setDraftActor(e.target.value)}
                placeholder="поиск по роли или имени…"
              />
            </label>

            <label className="checkbox-row" style={{ marginBlockEnd: "6px" }}>
              <input
                type="checkbox"
                checked={grouped}
                onChange={(e) => updateParams({ grouped: e.target.checked ? null : "false", offset: "0" })}
              />
              <Layers size={14} aria-hidden="true" />
              <span>Группировать похожие за 24 ч</span>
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
              <button
                type="button"
                className="btn btn--ghost"
                onClick={() => updateParams({ actor: null, offset: "0" })}
                title="Сбросить фильтр субъекта"
              >
                <RotateCcw size={14} aria-hidden="true" />
              </button>
            </div>
          </form>

          {listError && <ErrorBanner message={listError} />}

          <div className={`master-detail ${selectedId ? "has-detail" : ""}`}>
            <section className="card">
              <div className="card__header">
                <div className="row">
                  <span className="card__title">
                    {grouped ? "Группы инцидентов" : "Инциденты"}{" "}
                    {listData ? `(${formatInt(listData.total_items)})` : ""}
                  </span>
                  {listData && grouped && listData.total_incidents > listData.total_items && (
                    <span className="badge badge--accent">
                      Сжато из {formatInt(listData.total_incidents)} тревог
                    </span>
                  )}
                </div>

                <div className="row">
                  <button
                    type="button"
                    className="btn btn--sm"
                    disabled={offset === 0 || listLoading}
                    onClick={() => updateParams({ offset: String(Math.max(0, offset - 50)) })}
                  >
                    <ChevronLeft size={14} aria-hidden="true" />
                    Назад
                  </button>
                  <button
                    type="button"
                    className="btn btn--sm"
                    disabled={!listData?.has_more || listLoading}
                    onClick={() => updateParams({ offset: String(offset + 50) })}
                  >
                    Вперёд
                    <ChevronRight size={14} aria-hidden="true" />
                  </button>
                </div>
              </div>

              {listLoading ? (
                <LoadingBlock />
              ) : items.length === 0 ? (
                <EmptyState
                  title="Инцидентов по выбранным фильтрам нет"
                  description="Попробуйте переключить режим на «Чувствительный (1 %)» или «Все статусы»."
                />
              ) : (
                <div
                  className="table-wrap table-wrap--scroll"
                  role="region"
                  aria-label="Таблица инцидентов"
                  tabIndex={0}
                >
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Приоритет</th>
                        <th>Субъект и причина</th>
                        <th>Время ({timeZone === "utc" ? "UTC" : "Лок."})</th>
                        <th>Статус</th>
                      </tr>
                    </thead>
                    <tbody>
                      {items.map((inc) => (
                        <tr
                          key={inc.id}
                          className={`is-clickable deferred-row ${selectedId === inc.id ? "is-selected" : ""}`}
                          onClick={() => updateParams({ selected: String(inc.id) })}
                        >
                          <td>
                            <div className="row" style={{ gap: "4px" }}>
                              <PriorityBadge priority={inc.priority} />
                              {inc.group_count > 1 && (
                                <span className="badge badge--accent" title="Похожих инцидентов за 24 ч">
                                  ×{inc.group_count}
                                </span>
                              )}
                            </div>
                          </td>
                          <td>
                            <div style={{ fontWeight: 600 }} className="cell-trunc" title={inc.actor_key}>
                              {inc.actor_display_name ?? defaultPrincipalLabel(inc.actor_key)}
                            </div>
                            <div
                              style={{ fontSize: "var(--text-xs)", color: "var(--text-secondary)" }}
                              className="cell-trunc cell-trunc--wide"
                              title={inc.priority_explanation ?? inc.signature_summary ?? ""}
                            >
                              {inc.priority_explanation ?? inc.signature_summary ?? "—"}
                            </div>
                          </td>
                          <td className="mono num" style={{ fontSize: "var(--text-xs)", whiteSpace: "nowrap" }}>
                            {formatTimeShort(inc.session_started_at, timeZone)}
                          </td>
                          <td>
                            <StatusBadge status={inc.status} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            {selectedId && (
              <aside className="inspector" aria-label="Карточка триажа инцидента">
                <div className="inspector__head">
                  <div style={{ minInlineSize: 0 }}>
                    <div className="row" style={{ marginBlockEnd: "4px" }}>
                      <span className="mono" style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
                        Инцидент #{selectedId}
                      </span>
                      {detail && <PriorityBadge priority={detail.priority} />}
                      {detail && <StatusBadge status={detail.status} />}
                    </div>
                    <div style={{ fontWeight: 650, overflowWrap: "anywhere" }}>
                      {detail ? (detail.actor_display_name ?? defaultPrincipalLabel(detail.actor_key)) : "Загрузка…"}
                    </div>
                    {detail && (
                      <>
                        <div
                          className="mono"
                          style={{
                            fontSize: "var(--text-xs)",
                            color: "var(--text-muted)",
                            overflowWrap: "anywhere",
                            marginBlockStart: "2px",
                          }}
                        >
                          {detail.actor_key}
                        </div>
                        <div style={{ marginBlockStart: "4px" }}>
                          <Link
                            to={`/actors?selected=${encodeURIComponent(canonicalPrincipal(detail.actor_key))}`}
                            className="btn btn--ghost btn--sm"
                            style={{ paddingInline: "6px", blockSize: "24px", fontSize: "var(--text-xs)" }}
                          >
                            <Users size={12} aria-hidden="true" />
                            Профиль субъекта
                          </Link>
                        </div>
                      </>
                    )}
                  </div>
                  <button
                    type="button"
                    className="btn btn--ghost btn--icon"
                    onClick={() => updateParams({ selected: null })}
                    aria-label="Закрыть инспектор инцидента"
                  >
                    <X size={16} aria-hidden="true" />
                  </button>
                </div>

                <div className="inspector__body">
                  {detailLoading ? (
                    <LoadingBlock text="Загрузка деталей инцидента…" />
                  ) : detailError ? (
                    <ErrorBanner message={detailError} />
                  ) : detail ? (
                    <>
                      {triageBanner && (
                        <div className="banner banner--success" role="status">
                          <div className="banner__text">{triageBanner}</div>
                        </div>
                      )}

                      {detail.priority_explanation && (
                        <div className="banner banner--info">
                          <div>
                            <div className="banner__title">Причина тревоги</div>
                            <div className="banner__text">{detail.priority_explanation}</div>
                          </div>
                        </div>
                      )}

                      {detail.suppression_rule && (
                        <div className="banner">
                          <div>
                            <div className="banner__title">
                              Подавлен правилом #{detail.suppression_rule.id}
                            </div>
                            <div className="banner__text">
                              {detail.suppression_rule.reason} (до{" "}
                              {formatDateTime(detail.suppression_rule.expires_at, timeZone)})
                            </div>
                          </div>
                        </div>
                      )}

                      {detail.score && (
                        <div className="stack-md">
                          <ScoreGauge
                            label="LSTM-AE"
                            value={detail.score.lstm_mean}
                            thr01={detail.score.lstm_thr_01}
                            thr005={detail.score.lstm_thr_005}
                            alert01={detail.score.lstm_alert_01}
                            alert005={detail.score.lstm_alert_005}
                          />
                          <ScoreGauge
                            label="Марков-1"
                            value={detail.score.markov_mean}
                            thr01={detail.score.markov_thr_01}
                            thr005={detail.score.markov_thr_005}
                            alert01={detail.score.markov_alert_01}
                            alert005={detail.score.markov_alert_005}
                          />
                          <div className="row row--between">
                            <TierBadge tier={detail.threshold_tier} />
                            <Link
                              to={`/sessions/${encodeURIComponent(detail.session_id)}`}
                              className="btn btn--sm btn--primary"
                            >
                              Рентген сессии (8 групп, таймлайн)
                              <ExternalLink size={12} aria-hidden="true" />
                            </Link>
                          </div>
                        </div>
                      )}

                      <div className="stack-sm" style={{ borderBlockStart: "1px solid var(--border-subtle)", paddingBlockStart: "12px" }}>
                        <span className="field__label">Статус разбора (триаж)</span>
                        <div className="row">
                          {TRIAGE_OPTIONS.map((opt) => (
                            <button
                              key={opt.value}
                              type="button"
                              className={`btn btn--sm ${detail.status === opt.value ? "btn--primary" : ""}`}
                              disabled={savingTriage}
                              onClick={() => void handleTriage(opt.value)}
                            >
                              {opt.label}
                            </button>
                          ))}
                        </div>

                        <label className="field" style={{ marginBlockStart: "6px" }}>
                          <span className="field__label">Заметка аналитика</span>
                          <textarea
                            className="textarea"
                            value={noteDraft}
                            onChange={(e) => setNoteDraft(e.target.value)}
                            placeholder="Вывод по проверке инцидента…"
                          />
                        </label>

                        <div className="row row--between">
                          <button
                            type="button"
                            className="btn btn--sm"
                            disabled={savingTriage}
                            onClick={() => void handleTriage()}
                          >
                            <Save size={13} aria-hidden="true" />
                            Сохранить заметку
                          </button>

                          <button
                            type="button"
                            className="btn btn--sm"
                            onClick={() => openSuppressionFromIncident(detail)}
                            title="Создать временное правило подавления на основе этого инцидента"
                          >
                            <Ban size={13} aria-hidden="true" />
                            Создать правило подавления
                          </button>
                        </div>
                      </div>

                      <IncidentLlmPanel
                        incidentId={detail.id}
                        onDraftSuppression={openSuppressionFromLlmDraft}
                        onLatestAnalysisChange={setLatestLlmAnalysis}
                      />

                      <div
                        className="row row--between"
                        style={{
                          borderBlockStart: "1px solid var(--border-subtle)",
                          paddingBlockStart: "10px",
                          gap: "8px",
                          flexWrap: "wrap",
                        }}
                      >
                        <label
                          className="row"
                          style={{ gap: "6px", fontSize: "var(--text-xs)", color: "var(--text-secondary)" }}
                        >
                          <input
                            type="checkbox"
                            checked={exportRedacted}
                            onChange={(e) => setExportRedacted(e.target.checked)}
                          />
                          Обезличить экспорт
                        </label>
                        <div className="row" style={{ gap: "6px" }}>
                          <button
                            type="button"
                            className="btn btn--sm"
                            onClick={() => {
                              const md = formatIncidentMarkdown(detail, latestLlmAnalysis, {
                                redacted: exportRedacted,
                              });
                              triggerTextDownload(
                                `trailsentinel-incident-${detail.id}.md`,
                                md,
                                "text/markdown;charset=utf-8",
                              );
                            }}
                          >
                            <Download size={12} aria-hidden="true" />
                            Отчёт .md
                          </button>
                          <button
                            type="button"
                            className="btn btn--sm"
                            onClick={() => {
                              const obj = buildIncidentExportObject(detail, latestLlmAnalysis, {
                                redacted: exportRedacted,
                              });
                              triggerTextDownload(
                                `trailsentinel-incident-${detail.id}.json`,
                                JSON.stringify(obj, null, 2) + "\n",
                                "application/json;charset=utf-8",
                              );
                            }}
                          >
                            <Download size={12} aria-hidden="true" />
                            Отчёт .json
                          </button>
                        </div>
                      </div>

                      <div className="kv-grid">
                        <div className="kv-item">
                          <span className="kv-item__k">Начало сессии</span>
                          <span className="kv-item__v">{formatDateTime(detail.session_started_at, timeZone)}</span>
                        </div>
                        <div className="kv-item">
                          <span className="kv-item__k">Сигнатура группировки</span>
                          <CopyText value={detail.signature_summary} truncateHead={28} />
                        </div>
                      </div>

                      {detail.related_incidents.length > 0 && (
                        <div className="stack-sm">
                          <span className="field__label">
                            Похожие инциденты за ±24 ч ({detail.related_incidents.length})
                          </span>
                          <div className="stack-sm">
                            {detail.related_incidents.slice(0, 8).map((rel) => (
                              <button
                                key={rel.id}
                                type="button"
                                className="btn btn--sm"
                                style={{ justifyContent: "space-between" }}
                                onClick={() => updateParams({ selected: String(rel.id) })}
                              >
                                <span className="mono">
                                  #{rel.id} · {formatTimeShort(rel.session_started_at, timeZone)}
                                </span>
                                <StatusBadge status={rel.status} />
                              </button>
                            ))}
                          </div>
                        </div>
                      )}
                    </>
                  ) : null}
                </div>
              </aside>
            )}
          </div>
        </>
      )}

      <SuppressionModal
        open={supModalOpen}
        onClose={() => {
          setSupModalOpen(false);
          setSupDraftNotice(null);
        }}
        initialActor={supInitialActor}
        initialSignature={supInitialSig}
        initialReason={supInitialReason}
        initialExpiresInDays={supInitialDays}
        draftNotice={supDraftNotice}
        onCreated={(created) => {
          setTriageBanner(
            `Создано правило #${created.id}${created.suppressed_existing > 0 ? ` (подавлено открытых: ${created.suppressed_existing})` : ""}.`,
          );
          setSupDraftNotice(null);
          setReloadTick((t) => t + 1);
        }}
      />

      <DialogModal
        open={Boolean(deactivateTarget)}
        title="Отключить правило подавления?"
        onClose={() => setDeactivateTarget(null)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setDeactivateTarget(null)} disabled={deactivating}>
              Отмена
            </button>
            <button
              type="button"
              className="btn btn--danger"
              onClick={() => void handleDeactivateRule()}
              disabled={deactivating}
            >
              {deactivating ? "Отключение…" : "Отключить правило"}
            </button>
          </>
        }
      >
        {deactivateTarget && (
          <div className="stack-sm">
            <p style={{ fontSize: "var(--text-sm)" }}>
              Правило <strong>#{deactivateTarget.id}</strong> перестанет подавлять новые тревоги, но останется в
              журнале аудита.
            </p>
            <div className="kv-item">
              <span className="kv-item__k">Шаблон субъекта</span>
              <code className="kv-item__v">{deactivateTarget.actor_pattern}</code>
            </div>
            <div className="kv-item">
              <span className="kv-item__k">Сигнатура</span>
              <code className="kv-item__v">{deactivateTarget.token_signature}</code>
            </div>
          </div>
        )}
      </DialogModal>
    </div>
  );
}
