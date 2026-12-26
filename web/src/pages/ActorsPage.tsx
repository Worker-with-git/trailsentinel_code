import { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  AlertTriangle,
  ExternalLink,
  Layers,
  Plus,
  RotateCcw,
  Save,
  Search,
  ShieldOff,
  Sliders,
  Trash2,
  UserCheck,
  Wrench,
  X,
} from "lucide-react";
import { ApiError, api } from "../api/client";
import type {
  ActorCriticality,
  ActorDetailResponse,
  ActorEntityType,
  ActorListItem,
  ActorScope,
  ActorSensitivityMode,
  ActorsListResponse,
} from "../api/types";
import { usePreferences } from "../context/PreferencesContext";
import { useAutoRefresh } from "../hooks/useAutoRefresh";
import {
  ACTOR_CRITICALITY_LABELS,
  ACTOR_ENTITY_LABELS,
  ACTOR_SENSITIVITY_LABELS,
  formatDateTime,
  formatInt,
  formatPercent,
  formatScore,
  formatTimeShort,
} from "../utils/format";
import { PriorityBadge, StatusBadge } from "../components/Badges";
import { DialogModal } from "../components/DialogModal";
import { LlmReportPanel } from "../components/LlmBlocks";
import { CopyText, EmptyState, ErrorBanner, LoadingBlock } from "../components/StateBlocks";
import { SuppressionModal } from "../components/SuppressionModal";

type InspectorTab = "overview" | "tuning";

function CriticalityBadge({ criticality }: { criticality: ActorCriticality }) {
  const cls =
    criticality === "critical"
      ? "badge--danger"
      : criticality === "high"
        ? "badge--warn"
        : criticality === "low"
          ? "badge--neutral"
          : "badge--accent";
  return <span className={`badge ${cls}`}>{ACTOR_CRITICALITY_LABELS[criticality]}</span>;
}

function SensitivityBadge({ mode }: { mode: ActorSensitivityMode }) {
  const cls =
    mode === "custom"
      ? "badge--accent"
      : mode === "strict_005"
        ? "badge--ok"
        : mode === "sensitive_01"
          ? "badge--warn"
          : "badge--neutral";
  return <span className={`badge ${cls}`}>{ACTOR_SENSITIVITY_LABELS[mode].label}</span>;
}

function toDatetimeLocalValue(iso: string | null): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}T${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
}

export function ActorsPage() {
  const { timeZone, autoRefreshSeconds } = usePreferences();
  const [searchParams, setSearchParams] = useSearchParams();

  const scope = (searchParams.get("scope") as ActorScope | null) ?? "evaluated";
  const search = searchParams.get("search") ?? "";
  const entityType = (searchParams.get("entity_type") as ActorEntityType | "") ?? "";
  const criticality = (searchParams.get("criticality") as ActorCriticality | "") ?? "";
  const sensitivityMode = (searchParams.get("sensitivity_mode") as ActorSensitivityMode | "") ?? "";
  const selectedKey = searchParams.get("selected");

  const [draftSearch, setDraftSearch] = useState(search);
  const [listData, setListData] = useState<ActorsListResponse | null>(null);
  const [listLoading, setListLoading] = useState(true);
  const [listError, setListError] = useState<string | null>(null);

  const [detail, setDetail] = useState<ActorDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>("overview");

  // Состояние формы редактирования профиля и донастройки
  const [formDisplayName, setFormDisplayName] = useState("");
  const [formEntityType, setFormEntityType] = useState<ActorEntityType>("unknown");
  const [formCriticality, setFormCriticality] = useState<ActorCriticality>("normal");
  const [formOwnerTeam, setFormOwnerTeam] = useState("");
  const [formTags, setFormTags] = useState("");
  const [formDescription, setFormDescription] = useState("");
  const [formSensitivity, setFormSensitivity] = useState<ActorSensitivityMode>("inherit");
  const [formLstmThr, setFormLstmThr] = useState("");
  const [formMarkovThr, setFormMarkovThr] = useState("");
  const [formTuningReason, setFormTuningReason] = useState("");
  const [formMaintUntil, setFormMaintUntil] = useState("");
  const [formMaintReason, setFormMaintReason] = useState("");
  const [saving, setSaving] = useState(false);
  const [saveBanner, setSaveBanner] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);

  // Модалка ручного добавления субъекта
  const [createOpen, setCreateOpen] = useState(false);
  const [newPrincipalKey, setNewPrincipalKey] = useState("");
  const [newDisplayName, setNewDisplayName] = useState("");
  const [newEntityType, setNewEntityType] = useState<ActorEntityType>("human");
  const [newCriticality, setNewCriticality] = useState<ActorCriticality>("normal");
  const [newOwnerTeam, setNewOwnerTeam] = useState("");
  const [newDescription, setNewDescription] = useState("");
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  // Подтверждение сброса карточки и создание suppression
  const [resetConfirmOpen, setResetConfirmOpen] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [supModalOpen, setSupModalOpen] = useState(false);

  const [reloadTick, setReloadTick] = useState(0);

  useEffect(() => {
    setDraftSearch(search);
  }, [search]);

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

  // Загрузка списка субъектов
  const [silentListTick, setSilentListTick] = useState(0);
  useAutoRefresh({
    intervalSeconds: autoRefreshSeconds,
    paused: Boolean(selectedKey),
    onTick: () => setSilentListTick((t) => t + 1),
  });

  useEffect(() => {
    const ac = new AbortController();
    if (!listData) setListLoading(true);
    setListError(null);
    void api
      .listActors(
        {
          dataset: "own",
          scope,
          search: search || undefined,
          entity_type: entityType || undefined,
          criticality: criticality || undefined,
          sensitivity_mode: sensitivityMode || undefined,
          limit: 200,
        },
        ac.signal,
      )
      .then((res) => setListData(res))
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setListError(err instanceof ApiError ? err.detail : "Не удалось загрузить профили субъектов.");
      })
      .finally(() => setListLoading(false));
    return () => ac.abort();
  }, [scope, search, entityType, criticality, sensitivityMode, reloadTick, silentListTick]);

  // Сброс баннеров только при смене выбранного субъекта (не на reloadTick после сохранения)
  useEffect(() => {
    setSaveBanner(null);
    setSaveError(null);
  }, [selectedKey]);

  // Загрузка деталей выбранного субъекта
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
      .getActorDetail(selectedKey, { dataset: "own", sessions_limit: 15, incidents_limit: 20 }, ac.signal)
      .then((res) => {
        setDetail(res);
        setFormDisplayName(res.custom_display_name ?? "");
        setFormEntityType(res.entity_type);
        setFormCriticality(res.criticality);
        setFormOwnerTeam(res.owner_team ?? "");
        setFormTags(res.tags.join(", "));
        setFormDescription(res.description ?? "");
        setFormSensitivity(res.sensitivity_mode);
        setFormLstmThr(res.lstm_thr_override !== null ? String(res.lstm_thr_override) : "");
        setFormMarkovThr(res.markov_thr_override !== null ? String(res.markov_thr_override) : "");
        setFormTuningReason(res.tuning_reason ?? "");
        setFormMaintUntil(toDatetimeLocalValue(res.maintenance_until));
        setFormMaintReason(res.maintenance_reason ?? "");
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setDetailError(err instanceof ApiError ? err.detail : "Не удалось загрузить карточку субъекта.");
      })
      .finally(() => setDetailLoading(false));
    return () => ac.abort();
  }, [selectedKey, reloadTick]);

  const items: ActorListItem[] = listData?.items ?? [];

  // Клавиатурная навигация j / k / Esc
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (createOpen || resetConfirmOpen || supModalOpen) return;
      if (e.key === "Escape" && selectedKey) {
        updateParams({ selected: null });
      } else if ((e.key === "j" || e.key === "k") && items.length > 0) {
        const idx = selectedKey ? items.findIndex((x) => x.principal_key === selectedKey) : -1;
        const nextIdx =
          e.key === "j"
            ? Math.min(items.length - 1, idx + 1)
            : Math.max(0, idx <= 0 ? 0 : idx - 1);
        updateParams({ selected: items[nextIdx].principal_key });
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [items, selectedKey, updateParams, createOpen, resetConfirmOpen, supModalOpen]);

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail) return;
    setSaveError(null);
    setSaveBanner(null);

    const parsedLstm = formLstmThr.trim() ? Number(formLstmThr.trim().replace(",", ".")) : null;
    const parsedMarkov = formMarkovThr.trim() ? Number(formMarkovThr.trim().replace(",", ".")) : null;

    if (formSensitivity === "custom") {
      if ((parsedLstm === null || !Number.isFinite(parsedLstm)) && (parsedMarkov === null || !Number.isFinite(parsedMarkov))) {
        setSaveError("Для режима «Свои пороги» задайте хотя бы один положительный порог (LSTM-AE или Марков-1).");
        return;
      }
      if (formTuningReason.trim().length < 3) {
        setSaveError("Укажите причину персональной настройки порогов (минимум 3 символа).");
        return;
      }
    }

    let maintIso: string | null = null;
    if (formMaintUntil.trim()) {
      const parsedDate = new Date(`${formMaintUntil.trim()}Z`);
      if (Number.isNaN(parsedDate.getTime())) {
        setSaveError("Некорректная дата окончания окна обслуживания (UTC).");
        return;
      }
      maintIso = parsedDate.toISOString();
    }

    const tags = formTags
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);

    setSaving(true);
    try {
      await api.patchActorProfile({
        principal_key: detail.principal_key,
        display_name: formDisplayName.trim() || null,
        entity_type: formEntityType,
        criticality: formCriticality,
        owner_team: formOwnerTeam.trim() || null,
        description: formDescription.trim() || null,
        tags,
        sensitivity_mode: formSensitivity,
        lstm_thr_override: formSensitivity === "custom" ? parsedLstm : null,
        markov_thr_override: formSensitivity === "custom" ? parsedMarkov : null,
        tuning_reason: formTuningReason.trim() || null,
        maintenance_until: maintIso,
        maintenance_reason: maintIso ? formMaintReason.trim() || "Плановые работы" : null,
      });
      setSaveBanner("Карточка и настройки субъекта сохранены. Они применятся к новым и обновлённым сессиям без изменения сырых оценок моделей.");
      setReloadTick((t) => t + 1);
    } catch (err) {
      setSaveError(err instanceof ApiError ? err.detail : "Не удалось сохранить профиль субъекта.");
    } finally {
      setSaving(false);
    }
  };

  const applyQuickMaintenance = (hours: number) => {
    const target = new Date(Date.now() + hours * 3600 * 1000);
    setFormMaintUntil(toDatetimeLocalValue(target.toISOString()));
    if (!formMaintReason.trim()) {
      setFormMaintReason(`Плановые работы (${hours} ч)`);
    }
  };

  const handleCreateProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreateError(null);
    if (!newPrincipalKey.trim()) {
      setCreateError("Укажите канонический ключ субъекта (например, ARN роли или пользователя IAM).");
      return;
    }
    setCreating(true);
    try {
      const created = await api.createActorProfile({
        principal_key: newPrincipalKey.trim(),
        display_name: newDisplayName.trim() || null,
        entity_type: newEntityType,
        criticality: newCriticality,
        owner_team: newOwnerTeam.trim() || null,
        description: newDescription.trim() || null,
      });
      setCreateOpen(false);
      setNewPrincipalKey("");
      setNewDisplayName("");
      setNewOwnerTeam("");
      setNewDescription("");
      setReloadTick((t) => t + 1);
      updateParams({ selected: created.principal_key });
    } catch (err) {
      setCreateError(err instanceof ApiError ? err.detail : "Не удалось создать профиль субъекта.");
    } finally {
      setCreating(false);
    }
  };

  const handleResetProfile = async () => {
    if (!detail) return;
    setResetting(true);
    try {
      await api.deleteActorProfile(detail.principal_key);
      setResetConfirmOpen(false);
      if (detail.source === "manual") {
        updateParams({ selected: null });
      }
      setReloadTick((t) => t + 1);
    } catch (err) {
      setSaveError(err instanceof ApiError ? err.detail : "Не удалось сбросить профиль.");
      setResetConfirmOpen(false);
    } finally {
      setResetting(false);
    }
  };

  const resetFilters = () => {
    setSearchParams({ scope: "evaluated" });
  };

  const summary = listData?.summary;
  const maxTokenCount = detail?.baseline.top_tokens[0]?.count ?? 1;

  return (
    <div className="stack-md">
      <div className="page-head">
        <div>
          <h1 className="page-head__title">Профили субъектов (UEBA)</h1>
          <p className="page-head__desc">
            Канонические IAM-роли, пользователи и сервисы AWS: автоматический профиль поведения из логов, заметки
            аналитика и персональная донастройка чувствительности без изменения сырых оценок моделей.
          </p>
        </div>
        <div className="row">
          <button
            type="button"
            className="btn btn--primary btn--sm"
            onClick={() => {
              setCreateError(null);
              setCreateOpen(true);
            }}
          >
            <Plus size={14} aria-hidden="true" />
            Добавить субъект
          </button>
        </div>
      </div>

      {summary && (
        <section className="kpi-grid" aria-label="Сводка по субъектам">
          <div className="kpi-card">
            <span className="kpi-card__label">Активные субъекты</span>
            <span className="kpi-card__value">{formatInt(summary.evaluated)}</span>
            <span className="kpi-card__sub">оценены или с карточкой (из {formatInt(summary.total_all)})</span>
          </div>
          <div className="kpi-card">
            <span className="kpi-card__label">С тревогами</span>
            <span className="kpi-card__value">{formatInt(summary.with_incidents)}</span>
            <span className="kpi-card__sub">субъектов имеют инциденты</span>
          </div>
          <div className="kpi-card">
            <span className="kpi-card__label">Настроенные карточки</span>
            <span className="kpi-card__value">{formatInt(summary.configured)}</span>
            <span className="kpi-card__sub">с контекстом или донастройкой</span>
          </div>
          <div className="kpi-card">
            <span className="kpi-card__label">Окно обслуживания</span>
            <span className="kpi-card__value">{formatInt(summary.in_maintenance)}</span>
            <span className="kpi-card__sub">временное аудируемое подавление</span>
          </div>
        </section>
      )}

      <div className="segmented" role="tablist" aria-label="Фильтр охвата субъектов">
        {(
          [
            ["evaluated", `Активные (${summary ? formatInt(summary.evaluated) : "…"})`],
            ["with_incidents", `С тревогами (${summary ? formatInt(summary.with_incidents) : "…"})`],
            ["configured", `Настроенные (${summary ? formatInt(summary.configured) : "…"})`],
            ["all", `Все в логах (${summary ? formatInt(summary.total_all) : "…"})`],
          ] as Array<[ActorScope, string]>
        ).map(([val, label]) => (
          <button
            key={val}
            type="button"
            role="tab"
            aria-selected={scope === val}
            className={`segmented__btn ${scope === val ? "is-active" : ""}`}
            onClick={() => updateParams({ scope: val })}
          >
            {label}
          </button>
        ))}
      </div>

      <form
        className="filter-bar"
        onSubmit={(e) => {
          e.preventDefault();
          updateParams({ search: draftSearch.trim() || null });
        }}
      >
        <label className="field">
          <span className="field__label">Поиск (ARN, имя, команда, тег)</span>
          <input
            className="input"
            type="text"
            value={draftSearch}
            onChange={(e) => setDraftSearch(e.target.value)}
            placeholder="например: persona-dev, admin, AccountFullAccess"
          />
        </label>

        <label className="field" style={{ maxInlineSize: "165px" }}>
          <span className="field__label">Тип субъекта</span>
          <select
            className="select"
            value={entityType}
            onChange={(e) => updateParams({ entity_type: e.target.value || null })}
          >
            <option value="">Любой</option>
            {(Object.keys(ACTOR_ENTITY_LABELS) as ActorEntityType[]).map((k) => (
              <option key={k} value={k}>
                {ACTOR_ENTITY_LABELS[k]}
              </option>
            ))}
          </select>
        </label>

        <label className="field" style={{ maxInlineSize: "155px" }}>
          <span className="field__label">Критичность</span>
          <select
            className="select"
            value={criticality}
            onChange={(e) => updateParams({ criticality: e.target.value || null })}
          >
            <option value="">Любая</option>
            {(Object.keys(ACTOR_CRITICALITY_LABELS) as ActorCriticality[]).map((k) => (
              <option key={k} value={k}>
                {ACTOR_CRITICALITY_LABELS[k]}
              </option>
            ))}
          </select>
        </label>

        <label className="field" style={{ maxInlineSize: "185px" }}>
          <span className="field__label">Чувствительность</span>
          <select
            className="select"
            value={sensitivityMode}
            onChange={(e) => updateParams({ sensitivity_mode: e.target.value || null })}
          >
            <option value="">Любая</option>
            {(Object.keys(ACTOR_SENSITIVITY_LABELS) as ActorSensitivityMode[]).map((k) => (
              <option key={k} value={k}>
                {ACTOR_SENSITIVITY_LABELS[k].label}
              </option>
            ))}
          </select>
        </label>

        <div className="row" style={{ alignSelf: "flex-end" }}>
          <button type="submit" className="btn btn--primary btn--sm">
            <Search size={14} aria-hidden="true" />
            Найти
          </button>
          <button type="button" className="btn btn--ghost btn--sm" onClick={resetFilters}>
            <RotateCcw size={14} aria-hidden="true" />
            Сброс
          </button>
        </div>
      </form>

      {listError && <ErrorBanner message={listError} />}

      <div className={`master-detail ${selectedKey ? "has-detail" : ""}`}>
        <section className="card" style={{ minInlineSize: 0 }}>
          {listLoading ? (
            <LoadingBlock text="Загрузка профилей субъектов…" />
          ) : items.length === 0 ? (
            <EmptyState
              title="Субъекты по выбранным фильтрам не найдены"
              description="Переключите вкладку на «Все в логах» или добавьте субъект вручную кнопкой сверху."
            />
          ) : (
            <div className="table-wrap table-wrap--scroll" role="region" aria-label="Таблица субъектов" tabIndex={0}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Субъект (IAM)</th>
                    <th>Тип и критичность</th>
                    <th className="num">Сессии</th>
                    <th>Тревоги</th>
                    <th>Донастройка</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((item) => (
                    <tr
                      key={item.principal_key}
                      className={`is-clickable deferred-row ${selectedKey === item.principal_key ? "is-selected" : ""}`}
                      onClick={() => updateParams({ selected: item.principal_key })}
                    >
                      <td>
                        <div className="row" style={{ gap: "6px" }}>
                          <strong className="cell-trunc" title={item.display_name}>
                            {item.display_name}
                          </strong>
                          {item.has_profile && (
                            <span className="badge badge--accent" title="Заполнена карточка аналитика">
                              <UserCheck size={11} aria-hidden="true" />
                              Карточка
                            </span>
                          )}
                          {item.source === "manual" && (
                            <span className="badge badge--neutral" title="Создан вручную, логов пока нет">
                              Вручную
                            </span>
                          )}
                        </div>
                        <div
                          className="mono cell-trunc"
                          style={{
                            fontSize: "var(--text-xs)",
                            color: "var(--text-muted)",
                            maxInlineSize: selectedKey ? "210px" : "300px",
                          }}
                          title={item.principal_key}
                        >
                          {item.principal_key}
                        </div>
                        {(item.owner_team || item.tags.length > 0) && (
                          <div className="row" style={{ gap: "4px", marginBlockStart: "4px" }}>
                            {item.owner_team && <span className="badge badge--neutral">{item.owner_team}</span>}
                            {item.tags.slice(0, 3).map((tag) => (
                              <span key={tag} className="badge badge--neutral">
                                #{tag}
                              </span>
                            ))}
                          </div>
                        )}
                      </td>
                      <td>
                        <div className="stack-sm" style={{ gap: "4px" }}>
                          <span style={{ fontSize: "var(--text-xs)", color: "var(--text-secondary)" }}>
                            {ACTOR_ENTITY_LABELS[item.entity_type]}
                            {item.entity_type_inferred ? " (авто)" : ""}
                          </span>
                          <CriticalityBadge criticality={item.criticality} />
                        </div>
                      </td>
                      <td className="num mono" style={{ whiteSpace: "nowrap" }}>
                        <div>{formatInt(item.stats.sessions_total)}</div>
                        <div style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
                          оцен.: {formatInt(item.stats.scored_sessions)}
                        </div>
                      </td>
                      <td>
                        {item.stats.incidents_total > 0 ? (
                          <div className="row" style={{ gap: "4px", flexWrap: "wrap" }}>
                            {item.stats.incidents_open > 0 && (
                              <span className="badge badge--danger" title="Открытых инцидентов">
                                Откр: {formatInt(item.stats.incidents_open)}
                              </span>
                            )}
                            {item.stats.incidents_high > 0 && (
                              <span className="badge badge--warn" title="Всего с приоритетом high">
                                High: {formatInt(item.stats.incidents_high)}
                              </span>
                            )}
                            {item.stats.incidents_false_positive > 0 && (
                              <span className="badge badge--neutral" title="Ложные срабатывания">
                                FP: {formatInt(item.stats.incidents_false_positive)}
                              </span>
                            )}
                            <span style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
                              всего {formatInt(item.stats.incidents_total)}
                            </span>
                          </div>
                        ) : (
                          <span style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>0</span>
                        )}
                      </td>
                      <td>
                        <div className="stack-sm" style={{ gap: "4px" }}>
                          <SensitivityBadge mode={item.sensitivity_mode} />
                          {item.maintenance_active && (
                            <span className="badge badge--warn" title={item.maintenance_reason ?? "Окно обслуживания"}>
                              <Wrench size={11} aria-hidden="true" />
                              Обслуживание
                            </span>
                          )}
                          {item.stats.active_suppressions > 0 && (
                            <span style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
                              правил подавл.: {item.stats.active_suppressions}
                            </span>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {selectedKey && (
          <aside className="inspector" aria-label="Карточка профиля субъекта">
            <div className="inspector__head">
              <div style={{ minInlineSize: 0 }}>
                <div className="row" style={{ marginBlockEnd: "4px", gap: "6px" }}>
                  {detail && <CriticalityBadge criticality={detail.criticality} />}
                  {detail && <SensitivityBadge mode={detail.sensitivity_mode} />}
                  {detail?.maintenance_active && (
                    <span className="badge badge--warn">
                      <Wrench size={11} aria-hidden="true" />
                      Обслуживание
                    </span>
                  )}
                </div>
                <div style={{ fontWeight: 650, overflowWrap: "anywhere" }}>
                  {detail?.display_name ?? "Загрузка…"}
                </div>
                <div className="mono" style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)", overflowWrap: "anywhere" }}>
                  <CopyText value={detail?.principal_key ?? selectedKey} truncateHead={44} />
                </div>
              </div>
              <button
                type="button"
                className="btn btn--ghost btn--icon"
                onClick={() => updateParams({ selected: null })}
                aria-label="Закрыть карточку субъекта"
              >
                <X size={16} aria-hidden="true" />
              </button>
            </div>

            <div className="inspector__body">
              {detailLoading ? (
                <LoadingBlock text="Загрузка профиля и статистики субъекта…" />
              ) : detailError ? (
                <ErrorBanner message={detailError} />
              ) : detail ? (
                <>
                  <div className="row" style={{ flexWrap: "wrap", gap: "6px" }}>
                    <Link
                      to={`/incidents?actor=${encodeURIComponent(detail.principal_key)}&mode=all&tab=all`}
                      className="btn btn--sm"
                    >
                      <AlertTriangle size={13} aria-hidden="true" />
                      Инциденты ({formatInt(detail.stats.incidents_total)})
                    </Link>
                    <Link
                      to={`/sessions?actor=${encodeURIComponent(detail.principal_key)}&dataset=${encodeURIComponent(detail.dataset)}`}
                      className="btn btn--sm"
                    >
                      <Layers size={13} aria-hidden="true" />
                      Сессии ({formatInt(detail.stats.sessions_total)})
                    </Link>
                    <button
                      type="button"
                      className="btn btn--sm"
                      onClick={() => setSupModalOpen(true)}
                    >
                      <ShieldOff size={13} aria-hidden="true" />
                      Правило подавления
                    </button>
                  </div>

                  <div className="segmented" role="tablist" aria-label="Разделы карточки субъекта">
                    <button
                      type="button"
                      role="tab"
                      aria-selected={inspectorTab === "overview"}
                      className={`segmented__btn ${inspectorTab === "overview" ? "is-active" : ""}`}
                      onClick={() => setInspectorTab("overview")}
                    >
                      Профиль и поведение
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={inspectorTab === "tuning"}
                      className={`segmented__btn ${inspectorTab === "tuning" ? "is-active" : ""}`}
                      onClick={() => setInspectorTab("tuning")}
                    >
                      <Sliders size={13} aria-hidden="true" style={{ marginInlineEnd: "4px", verticalAlign: "-2px" }} />
                      Донастройка и карточка
                    </button>
                  </div>

                  {inspectorTab === "overview" ? (
                    <div className="stack-md">
                      {detail.maintenance_active && (
                        <div className="banner banner--warn">
                          <div>
                            <div className="banner__title">
                              Активно окно обслуживания до {formatDateTime(detail.maintenance_until, timeZone)}
                            </div>
                            <div className="banner__text">
                              {detail.maintenance_reason ?? "Плановые работы"} — новые тревоги автоматически получают
                              статус «Подавлен» с записью в аудит.
                            </div>
                          </div>
                        </div>
                      )}

                      {detail.description && (
                        <div className="banner banner--info">
                          <div>
                            <div className="banner__title">Контекст аналитика</div>
                            <div className="banner__text">{detail.description}</div>
                          </div>
                        </div>
                      )}

                      <div className="card" style={{ padding: "12px" }}>
                        <h3 style={{ fontSize: "var(--text-sm)", marginBlockEnd: "8px" }}>Базовый профиль (Baseline)</h3>
                        <dl className="kv">
                          <dt>Тип / Владелец</dt>
                          <dd>
                            {ACTOR_ENTITY_LABELS[detail.entity_type]}
                            {detail.entity_type_inferred ? " (определён автоматически)" : ""}
                            {detail.owner_team ? ` · ${detail.owner_team}` : ""}
                          </dd>
                          <dt>Период в логах</dt>
                          <dd>
                            {detail.stats.first_seen_at
                              ? `${formatTimeShort(detail.stats.first_seen_at, timeZone)} — ${formatTimeShort(detail.stats.last_seen_at, timeZone)}`
                              : "Логов пока нет"}
                          </dd>
                          <dt>Сессий / Событий</dt>
                          <dd className="num">
                            {formatInt(detail.stats.sessions_total)} сессий ({formatInt(detail.stats.scored_sessions)}{" "}
                            оценено) · {formatInt(detail.stats.events_total)} событий
                          </dd>
                          <dt>LSTM-AE (мед. / макс.)</dt>
                          <dd className="mono num">
                            {formatScore(detail.stats.lstm_mean_median)} / {formatScore(detail.stats.lstm_mean_max)}
                            {detail.base_thresholds.lstm_thr_01 !== null && (
                              <span style={{ color: "var(--text-muted)" }}>
                                {" "}
                                (пороги {formatScore(detail.base_thresholds.lstm_thr_01, 3)} /{" "}
                                {formatScore(detail.base_thresholds.lstm_thr_005, 3)})
                              </span>
                            )}
                          </dd>
                          <dt>Марков-1 (мед. / макс.)</dt>
                          <dd className="mono num">
                            {formatScore(detail.stats.markov_mean_median)} / {formatScore(detail.stats.markov_mean_max)}
                            {detail.base_thresholds.markov_thr_01 !== null && (
                              <span style={{ color: "var(--text-muted)" }}>
                                {" "}
                                (пороги {formatScore(detail.base_thresholds.markov_thr_01, 3)} /{" "}
                                {formatScore(detail.base_thresholds.markov_thr_005, 3)})
                              </span>
                            )}
                          </dd>
                          <dt>Чтение / Ошибки</dt>
                          <dd className="num">
                            readOnly: {formatPercent(detail.baseline.read_only_ratio)} · ошибок:{" "}
                            {formatInt(detail.baseline.error_events_count)} (по {formatInt(detail.baseline.sample_sessions_count)}{" "}
                            посл. сессиям)
                          </dd>
                          <dt>Регионы AWS</dt>
                          <dd>
                            {detail.baseline.regions.length > 0
                              ? detail.baseline.regions.map((r) => `${r.region} (${formatInt(r.count)})`).join(", ")
                              : "—"}
                          </dd>
                        </dl>
                      </div>

                      {detail.baseline.top_tokens.length > 0 && (
                        <div className="card" style={{ padding: "12px" }}>
                          <h3 style={{ fontSize: "var(--text-sm)", marginBlockEnd: "8px" }}>
                            Частые API-вызовы (по {formatInt(detail.baseline.sample_events_count)} событиям)
                          </h3>
                          <div className="stack-sm">
                            {detail.baseline.top_tokens.map((t) => {
                              const pct = Math.max(4, Math.round((t.count / maxTokenCount) * 100));
                              return (
                                <div key={t.token} style={{ fontSize: "var(--text-xs)" }}>
                                  <div className="row row--between" style={{ marginBlockEnd: "2px" }}>
                                    <span className="mono cell-trunc" title={t.token}>
                                      {t.token}
                                    </span>
                                    <span className="mono num" style={{ color: "var(--text-muted)", whiteSpace: "nowrap" }}>
                                      {formatInt(t.count)}
                                    </span>
                                  </div>
                                  <div
                                    style={{
                                      blockSize: "5px",
                                      borderRadius: "999px",
                                      background: "var(--bg-subtle)",
                                      overflow: "hidden",
                                    }}
                                  >
                                    <div
                                      style={{
                                        inlineSize: `${pct}%`,
                                        blockSize: "100%",
                                        background: "var(--accent)",
                                        borderRadius: "999px",
                                      }}
                                    />
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        </div>
                      )}

                      <LlmReportPanel
                        mode="actor"
                        principalKey={detail.principal_key}
                        dataset={detail.dataset}
                        title="LLM-сводка по субъекту"
                        subtitle="Анализ профиля и истории тревог строго по кнопке (0 авто-изменений)."
                      />

                      <div className="card" style={{ padding: "12px" }}>
                        <h3 style={{ fontSize: "var(--text-sm)", marginBlockEnd: "8px" }}>
                          Последние тревоги ({formatInt(detail.recent_incidents.length)} из{" "}
                          {formatInt(detail.stats.incidents_total)})
                        </h3>
                        {detail.recent_incidents.length === 0 ? (
                          <div style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
                            Инцидентов для этого субъекта нет.
                          </div>
                        ) : (
                          <div className="stack-sm">
                            {detail.recent_incidents.slice(0, 8).map((inc) => (
                              <div
                                key={inc.id}
                                className="row row--between"
                                style={{
                                  padding: "6px 8px",
                                  borderRadius: "var(--radius-sm)",
                                  background: "var(--bg-subtle)",
                                  gap: "8px",
                                }}
                              >
                                <div style={{ minInlineSize: 0 }}>
                                  <div className="row" style={{ gap: "4px" }}>
                                    <PriorityBadge priority={inc.priority} />
                                    <StatusBadge status={inc.status} />
                                    <span className="mono" style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
                                      {formatTimeShort(inc.session_started_at, timeZone)}
                                    </span>
                                  </div>
                                  <div
                                    className="cell-trunc"
                                    style={{ fontSize: "var(--text-xs)", color: "var(--text-secondary)", marginBlockStart: "2px" }}
                                    title={inc.priority_explanation ?? inc.signature_summary ?? ""}
                                  >
                                    {inc.priority_explanation ?? inc.signature_summary ?? "—"}
                                  </div>
                                </div>
                                <Link
                                  to={`/incidents?selected=${inc.id}&mode=all&tab=all`}
                                  className="btn btn--ghost btn--sm"
                                  title="Открыть инцидент"
                                >
                                  #{inc.id}
                                  <ExternalLink size={12} aria-hidden="true" />
                                </Link>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>

                      {detail.recent_sessions.length > 0 && (
                        <div className="card" style={{ padding: "12px" }}>
                          <h3 style={{ fontSize: "var(--text-sm)", marginBlockEnd: "8px" }}>
                            Последние сессии ({formatInt(detail.recent_sessions.length)})
                          </h3>
                          <div className="stack-sm">
                            {detail.recent_sessions.slice(0, 6).map((s) => (
                              <div
                                key={s.session_id}
                                className="row row--between"
                                style={{
                                  padding: "6px 8px",
                                  borderRadius: "var(--radius-sm)",
                                  background: "var(--bg-subtle)",
                                  gap: "8px",
                                  fontSize: "var(--text-xs)",
                                }}
                              >
                                <div className="row" style={{ gap: "6px", minInlineSize: 0 }}>
                                  <PriorityBadge priority={s.priority} />
                                  <span className="mono">{formatTimeShort(s.started_at, timeZone)}</span>
                                  <span style={{ color: "var(--text-muted)" }}>
                                    {formatInt(s.events)} соб. · LSTM {formatScore(s.lstm_mean, 3)}
                                  </span>
                                </div>
                                <Link to={`/sessions/${encodeURIComponent(s.session_id)}`} className="btn btn--ghost btn--sm">
                                  Рентген
                                  <ExternalLink size={12} aria-hidden="true" />
                                </Link>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  ) : (
                    /* Вкладка «Донастройка и карточка» */
                    <div className="stack-md">
                      {saveBanner && (
                        <div className="banner banner--success" role="status">
                          <div className="banner__text">{saveBanner}</div>
                        </div>
                      )}
                      {saveError && <ErrorBanner title="Ошибка сохранения" message={saveError} />}

                      <form className="stack-md" onSubmit={handleSaveProfile}>
                        <div className="card stack-sm" style={{ padding: "12px" }}>
                          <h3 style={{ fontSize: "var(--text-sm)" }}>Карточка субъекта</h3>
                          <label className="field">
                            <span className="field__label">Отображаемое имя</span>
                            <input
                              className="input"
                              type="text"
                              value={formDisplayName}
                              onChange={(e) => setFormDisplayName(e.target.value)}
                              placeholder={detail.default_label}
                              maxLength={160}
                            />
                          </label>

                          <div className="grid-2">
                            <label className="field">
                              <span className="field__label">Тип субъекта</span>
                              <select
                                className="select"
                                value={formEntityType}
                                onChange={(e) => setFormEntityType(e.target.value as ActorEntityType)}
                              >
                                {(Object.keys(ACTOR_ENTITY_LABELS) as ActorEntityType[]).map((k) => (
                                  <option key={k} value={k}>
                                    {ACTOR_ENTITY_LABELS[k]}
                                  </option>
                                ))}
                              </select>
                            </label>
                            <label className="field">
                              <span className="field__label">Критичность</span>
                              <select
                                className="select"
                                value={formCriticality}
                                onChange={(e) => setFormCriticality(e.target.value as ActorCriticality)}
                              >
                                {(Object.keys(ACTOR_CRITICALITY_LABELS) as ActorCriticality[]).map((k) => (
                                  <option key={k} value={k}>
                                    {ACTOR_CRITICALITY_LABELS[k]}
                                  </option>
                                ))}
                              </select>
                            </label>
                          </div>

                          <div className="grid-2">
                            <label className="field">
                              <span className="field__label">Команда / владелец</span>
                              <input
                                className="input"
                                type="text"
                                value={formOwnerTeam}
                                onChange={(e) => setFormOwnerTeam(e.target.value)}
                                placeholder="например: Platform / SRE"
                                maxLength={160}
                              />
                            </label>
                            <label className="field">
                              <span className="field__label">Теги (через запятую)</span>
                              <input
                                className="input"
                                type="text"
                                value={formTags}
                                onChange={(e) => setFormTags(e.target.value)}
                                placeholder="ci-cd, break-glass, dev"
                              />
                            </label>
                          </div>

                          <label className="field">
                            <span className="field__label">Описание и штатное поведение</span>
                            <textarea
                              className="textarea"
                              value={formDescription}
                              onChange={(e) => setFormDescription(e.target.value)}
                              placeholder="Какие задачи выполняет роль/пользователь, что для него норма…"
                              maxLength={4000}
                            />
                          </label>
                        </div>

                        <div className="card stack-sm" style={{ padding: "12px" }}>
                          <h3 style={{ fontSize: "var(--text-sm)" }}>Донастройка снижения ложных срабатываний</h3>
                          <div style={{ fontSize: "var(--text-xs)", color: "var(--text-secondary)" }}>
                            Влияет только на создание новых операционных инцидентов. Сырые оценки моделей в{" "}
                            <code>session_scores</code> сохраняются неизменными.
                          </div>

                          <label className="field">
                            <span className="field__label">Режим чувствительности</span>
                            <select
                              className="select"
                              value={formSensitivity}
                              onChange={(e) => setFormSensitivity(e.target.value as ActorSensitivityMode)}
                            >
                              {(Object.keys(ACTOR_SENSITIVITY_LABELS) as ActorSensitivityMode[]).map((k) => (
                                <option key={k} value={k}>
                                  {ACTOR_SENSITIVITY_LABELS[k].label}
                                </option>
                              ))}
                            </select>
                            <span style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
                              {ACTOR_SENSITIVITY_LABELS[formSensitivity].desc}
                            </span>
                          </label>

                          {formSensitivity === "custom" && (
                            <div className="stack-sm">
                              <div className="grid-2">
                                <label className="field">
                                  <span className="field__label">
                                    Порог LSTM-AE (база: {formatScore(detail.base_thresholds.lstm_thr_01, 3)} /{" "}
                                    {formatScore(detail.base_thresholds.lstm_thr_005, 3)})
                                  </span>
                                  <input
                                    className="input mono"
                                    type="number"
                                    step="0.001"
                                    min="0.001"
                                    value={formLstmThr}
                                    onChange={(e) => setFormLstmThr(e.target.value)}
                                    placeholder={
                                      detail.base_thresholds.lstm_thr_005 !== null
                                        ? String(detail.base_thresholds.lstm_thr_005.toFixed(4))
                                        : "0.6000"
                                    }
                                  />
                                </label>
                                <label className="field">
                                  <span className="field__label">
                                    Порог Марков-1 (база: {formatScore(detail.base_thresholds.markov_thr_01, 3)} /{" "}
                                    {formatScore(detail.base_thresholds.markov_thr_005, 3)})
                                  </span>
                                  <input
                                    className="input mono"
                                    type="number"
                                    step="0.001"
                                    min="0.001"
                                    value={formMarkovThr}
                                    onChange={(e) => setFormMarkovThr(e.target.value)}
                                    placeholder={
                                      detail.base_thresholds.markov_thr_005 !== null
                                        ? String(detail.base_thresholds.markov_thr_005.toFixed(4))
                                        : "2.5000"
                                    }
                                  />
                                </label>
                              </div>
                            </div>
                          )}

                          {formSensitivity !== "inherit" && (
                            <label className="field">
                              <span className="field__label">
                                Причина донастройки {formSensitivity === "custom" ? "(обязательно)" : "(для аудита)"}
                              </span>
                              <input
                                className="input"
                                type="text"
                                value={formTuningReason}
                                onChange={(e) => setFormTuningReason(e.target.value)}
                                placeholder="например: высокая вариативность dev-задач, частые FP на пороге 1 %"
                                maxLength={1000}
                              />
                            </label>
                          )}
                        </div>

                        <div className="card stack-sm" style={{ padding: "12px" }}>
                          <div className="row row--between">
                            <h3 style={{ fontSize: "var(--text-sm)" }}>Окно обслуживания (UTC)</h3>
                            <div className="row" style={{ gap: "4px" }}>
                              <button type="button" className="btn btn--ghost btn--sm" onClick={() => applyQuickMaintenance(2)}>
                                +2 ч
                              </button>
                              <button type="button" className="btn btn--ghost btn--sm" onClick={() => applyQuickMaintenance(24)}>
                                +24 ч
                              </button>
                              <button
                                type="button"
                                className="btn btn--ghost btn--sm"
                                onClick={() => {
                                  setFormMaintUntil("");
                                  setFormMaintReason("");
                                }}
                              >
                                Снять
                              </button>
                            </div>
                          </div>
                          <label className="field">
                            <span className="field__label">Действует до (UTC)</span>
                            <input
                              className="input mono"
                              type="datetime-local"
                              value={formMaintUntil}
                              onChange={(e) => setFormMaintUntil(e.target.value)}
                            />
                          </label>
                          <label className="field">
                            <span className="field__label">Причина окна обслуживания</span>
                            <input
                              className="input"
                              type="text"
                              value={formMaintReason}
                              onChange={(e) => setFormMaintReason(e.target.value)}
                              placeholder="например: плановая миграция инфраструктуры"
                              maxLength={1000}
                            />
                          </label>
                        </div>

                        <div className="row row--between">
                          <button type="submit" className="btn btn--primary" disabled={saving}>
                            <Save size={14} aria-hidden="true" />
                            {saving ? "Сохранение…" : "Сохранить профиль"}
                          </button>
                          {detail.has_profile && (
                            <button
                              type="button"
                              className="btn btn--danger btn--sm"
                              onClick={() => setResetConfirmOpen(true)}
                            >
                              <Trash2 size={13} aria-hidden="true" />
                              Сбросить карточку
                            </button>
                          )}
                        </div>
                      </form>

                      <div className="card stack-sm" style={{ padding: "12px" }}>
                        <div className="row row--between">
                          <h3 style={{ fontSize: "var(--text-sm)" }}>
                            Правила подавления субъекта ({formatInt(detail.suppressions.length)})
                          </h3>
                          <button type="button" className="btn btn--sm" onClick={() => setSupModalOpen(true)}>
                            <Plus size={13} aria-hidden="true" />
                            Добавить
                          </button>
                        </div>
                        {detail.suppressions.length === 0 ? (
                          <div style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
                            Связанных правил подавления нет. Шаблон для создания:{" "}
                            <code>{detail.suggested_actor_pattern}</code>
                          </div>
                        ) : (
                          <div className="stack-sm">
                            {detail.suppressions.map((rule) => (
                              <div
                                key={rule.id}
                                style={{
                                  padding: "8px",
                                  borderRadius: "var(--radius-sm)",
                                  background: "var(--bg-subtle)",
                                  fontSize: "var(--text-xs)",
                                }}
                              >
                                <div className="row row--between">
                                  <span className="mono">{rule.token_signature}</span>
                                  <span className={`badge ${rule.is_effective ? "badge--ok" : "badge--neutral"}`}>
                                    {rule.is_effective ? "Активно" : "Неактивно"}
                                  </span>
                                </div>
                                <div style={{ color: "var(--text-secondary)", marginBlockStart: "2px" }}>
                                  {rule.reason}
                                </div>
                                <div style={{ color: "var(--text-muted)", marginBlockStart: "2px" }}>
                                  До {formatDateTime(rule.expires_at, timeZone)} · срабатываний: {rule.hit_count}
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </>
              ) : null}
            </div>
          </aside>
        )}
      </div>

      <DialogModal
        open={createOpen}
        title="Добавить субъект (IAM-профиль)"
        onClose={() => setCreateOpen(false)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setCreateOpen(false)} disabled={creating}>
              Отмена
            </button>
            <button
              type="submit"
              form="actor-create-form"
              className="btn btn--primary"
              disabled={creating || !newPrincipalKey.trim()}
            >
              {creating ? "Создание…" : "Создать профиль"}
            </button>
          </>
        }
      >
        <form id="actor-create-form" className="stack-md" onSubmit={handleCreateProfile}>
          <div className="banner banner--info">
            <div className="banner__text">
              Можно заранее завести карточку для новой IAM-роли или пользователя — как только появятся события
              CloudTrail, профиль автоматически свяжется с сессиями и тревогами.
            </div>
          </div>
          {createError && <ErrorBanner title="Не удалось создать профиль" message={createError} />}
          <label className="field">
            <span className="field__label">Канонический ключ субъекта (principal_key)</span>
            <input
              className="input mono"
              type="text"
              value={newPrincipalKey}
              onChange={(e) => setNewPrincipalKey(e.target.value)}
              placeholder="arn:aws:sts::123456789012:assumed-role/my-role"
              required
            />
          </label>
          <label className="field">
            <span className="field__label">Отображаемое имя</span>
            <input
              className="input"
              type="text"
              value={newDisplayName}
              onChange={(e) => setNewDisplayName(e.target.value)}
              placeholder="например: Новый инженер дежурной смены"
            />
          </label>
          <div className="grid-2">
            <label className="field">
              <span className="field__label">Тип субъекта</span>
              <select
                className="select"
                value={newEntityType}
                onChange={(e) => setNewEntityType(e.target.value as ActorEntityType)}
              >
                {(Object.keys(ACTOR_ENTITY_LABELS) as ActorEntityType[]).map((k) => (
                  <option key={k} value={k}>
                    {ACTOR_ENTITY_LABELS[k]}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span className="field__label">Критичность</span>
              <select
                className="select"
                value={newCriticality}
                onChange={(e) => setNewCriticality(e.target.value as ActorCriticality)}
              >
                {(Object.keys(ACTOR_CRITICALITY_LABELS) as ActorCriticality[]).map((k) => (
                  <option key={k} value={k}>
                    {ACTOR_CRITICALITY_LABELS[k]}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <label className="field">
            <span className="field__label">Команда / владелец</span>
            <input
              className="input"
              type="text"
              value={newOwnerTeam}
              onChange={(e) => setNewOwnerTeam(e.target.value)}
              placeholder="например: SecOps"
            />
          </label>
          <label className="field">
            <span className="field__label">Описание</span>
            <textarea
              className="textarea"
              value={newDescription}
              onChange={(e) => setNewDescription(e.target.value)}
              placeholder="Назначение учётной записи, ожидаемые сервисы и часы работы…"
            />
          </label>
        </form>
      </DialogModal>

      <DialogModal
        open={resetConfirmOpen}
        title="Сбросить карточку и донастройки субъекта?"
        onClose={() => setResetConfirmOpen(false)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setResetConfirmOpen(false)} disabled={resetting}>
              Отмена
            </button>
            <button type="button" className="btn btn--danger" onClick={() => void handleResetProfile()} disabled={resetting}>
              {resetting ? "Сброс…" : "Сбросить"}
            </button>
          </>
        }
      >
        <p style={{ fontSize: "var(--text-sm)", color: "var(--text-secondary)" }}>
          Пользовательские поля и донастройка чувствительности для <code>{detail?.principal_key}</code> будут удалены,
          субъект вернётся к режиму по умолчанию. Статистика из логов и существующие инциденты сохранятся.
        </p>
      </DialogModal>

      <SuppressionModal
        open={supModalOpen}
        onClose={() => setSupModalOpen(false)}
        initialActor={detail?.suggested_actor_pattern ?? ""}
        initialSignature="*"
        onCreated={() => setReloadTick((t) => t + 1)}
      />
    </div>
  );
}
