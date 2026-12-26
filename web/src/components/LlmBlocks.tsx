import { useCallback, useEffect, useMemo, useState } from "react";
import { Bot, Download, Eye, FileText, RefreshCw, ShieldAlert, Sparkles } from "lucide-react";
import { ApiError, api } from "../api/client";
import type {
  LlmAlertQualityVerdict,
  LlmIncidentAnalysisItem,
  LlmIncidentVerdict,
  LlmPeriodKey,
  LlmProfile,
  LlmReportItem,
  LlmRiskLevel,
  LlmStatusInfo,
  LlmSuppressionDraftResponse,
  LlmTriageLabel,
} from "../api/types";
import { usePreferences } from "../context/PreferencesContext";
import { formatLlmReportMarkdown, triggerTextDownload } from "../utils/exportReport";
import { formatDateTime } from "../utils/format";

const LLM_CHOICE_STORAGE_KEY = "ts-llm-choice";

const TRIAGE_LABELS_RU: Record<LlmTriageLabel, { label: string; cls: string }> = {
  likely_benign: { label: "Вероятно штатное", cls: "badge--success" },
  needs_review: { label: "Требует проверки", cls: "badge--warn" },
  likely_malicious: { label: "Вероятно атака", cls: "badge--danger" },
};

const ACTION_LABELS_RU: Record<string, string> = {
  acknowledge: "Взять в работу",
  investigate: "Расследовать подробно",
  false_positive_candidate: "Кандидат на ложное срабатывание",
  escalate: "Эскалировать",
};

const CONFIDENCE_LABELS_RU: Record<string, string> = {
  low: "низкая",
  medium: "средняя",
  high: "высокая",
};

const RISK_LABELS_RU: Record<LlmRiskLevel, { label: string; cls: string }> = {
  low: { label: "Низкий риск", cls: "badge--success" },
  medium: { label: "Умеренный риск", cls: "badge--warn" },
  high: { label: "Высокий риск", cls: "badge--danger" },
};

const INCIDENT_VERDICT_RU: Record<LlmIncidentVerdict, { label: string; cls: string }> = {
  likely_true_positive: { label: "Гипотеза: истинная тревога (TP)", cls: "badge--danger" },
  likely_false_positive: { label: "Гипотеза: ложное срабатывание (FP)", cls: "badge--success" },
  inconclusive: { label: "Гипотеза: недостаточно данных", cls: "badge--warn" },
};

const REPORT_QUALITY_VERDICT_RU: Record<LlmAlertQualityVerdict, { label: string; cls: string }> = {
  mostly_false_positive: { label: "Гипотеза: преимущественно ложные тревоги", cls: "badge--success" },
  mixed_needs_review: { label: "Гипотеза: смешанная картина, нужна проверка", cls: "badge--warn" },
  likely_true_positive: { label: "Гипотеза: вероятны реальные инциденты", cls: "badge--danger" },
  no_incidents: { label: "Инцидентов нет", cls: "badge--neutral" },
};

const PERIOD_LABELS: Array<{ value: LlmPeriodKey; label: string }> = [
  { value: "post_cut", label: "После cut" },
  { value: "7d", label: "7 дней" },
  { value: "30d", label: "30 дней" },
  { value: "all", label: "Всё время" },
];

export interface LlmChoiceOption {
  key: string;
  profile: LlmProfile;
  model: string;
  label: string;
  ready: boolean;
  reason: string | null;
}

function buildChoiceOptions(llmStatus: LlmStatusInfo | null): LlmChoiceOption[] {
  if (!llmStatus) return [];
  if (llmStatus.profiles && llmStatus.profiles.length > 0) {
    const out: LlmChoiceOption[] = [];
    for (const p of llmStatus.profiles) {
      const models = p.models.length > 0 ? p.models : p.default_model ? [p.default_model] : [];
      for (const m of models) {
        out.push({
          key: `${p.profile}::${m}`,
          profile: p.profile,
          model: m,
          label: `${p.label} — ${m}${p.ready ? "" : " (недоступна)"}`,
          ready: p.ready,
          reason: p.reason,
        });
      }
    }
    return out;
  }
  const profile: LlmProfile = llmStatus.profile === "local-detailed" ? "local-detailed" : "cloud-redacted";
  const model = llmStatus.model ?? "";
  if (!model) return [];
  return [
    {
      key: `${profile}::${model}`,
      profile,
      model,
      label: `${profile === "local-detailed" ? "Локально · loopback" : "Облако · обезличено"} — ${model}`,
      ready: llmStatus.ready,
      reason: llmStatus.reason,
    },
  ];
}

function useLlmChoice(llmStatus: LlmStatusInfo | null) {
  const options = useMemo(() => buildChoiceOptions(llmStatus), [llmStatus]);
  const [selectedKey, setSelectedKey] = useState<string>(() => {
    try {
      return localStorage.getItem(LLM_CHOICE_STORAGE_KEY) ?? "";
    } catch {
      return "";
    }
  });

  const activeOption = useMemo<LlmChoiceOption | null>(() => {
    if (options.length === 0) return null;
    const saved = options.find((o) => o.key === selectedKey);
    if (saved) return saved;
    if (llmStatus?.profile && llmStatus?.model) {
      const def = options.find((o) => o.profile === llmStatus.profile && o.model === llmStatus.model);
      if (def) return def;
    }
    return options.find((o) => o.ready) ?? options[0];
  }, [options, selectedKey, llmStatus]);

  const selectOption = useCallback((nextKey: string) => {
    setSelectedKey(nextKey);
    try {
      localStorage.setItem(LLM_CHOICE_STORAGE_KEY, nextKey);
    } catch {
      // ignore storage errors
    }
  }, []);

  return { options, activeOption, selectOption };
}

export function LlmProfileBadge({ profile }: { profile: LlmProfile | string }) {
  if (profile === "local-detailed") {
    return <span className="badge badge--accent">Локально · loopback</span>;
  }
  return <span className="badge badge--neutral">Облако · обезличено</span>;
}

export function LlmTriageBadge({ label }: { label: LlmTriageLabel }) {
  const meta = TRIAGE_LABELS_RU[label] ?? { label, cls: "badge--neutral" };
  return <span className={`badge ${meta.cls}`}>{meta.label}</span>;
}

export function LlmRiskBadge({ level }: { level: LlmRiskLevel }) {
  const meta = RISK_LABELS_RU[level] ?? { label: level, cls: "badge--neutral" };
  return <span className={`badge ${meta.cls}`}>{meta.label}</span>;
}

export function LlmVerdictBadge({ verdict }: { verdict: LlmIncidentVerdict }) {
  const meta = INCIDENT_VERDICT_RU[verdict] ?? { label: verdict, cls: "badge--neutral" };
  return <span className={`badge ${meta.cls}`}>{meta.label}</span>;
}

export function LlmAlertQualityBadge({ verdict }: { verdict: LlmAlertQualityVerdict }) {
  const meta = REPORT_QUALITY_VERDICT_RU[verdict] ?? { label: verdict, cls: "badge--neutral" };
  return <span className={`badge ${meta.cls}`}>{meta.label}</span>;
}

export function PromptSummaryDisclosure({
  summary,
  profile,
  label = "Что отправлено в LLM",
}: {
  summary: Record<string, unknown>;
  profile: string;
  label?: string;
}) {
  return (
    <details className="llm-disclosure">
      <summary className="llm-disclosure__summary">
        <Eye size={13} aria-hidden="true" />
        <span>
          {label} (<code>prompt_summary_json</code>,{" "}
          {profile === "cloud-redacted" ? "обезличено" : "локальный контур"})
        </span>
      </summary>
      <pre className="llm-json-pre">{JSON.stringify(summary, null, 2)}</pre>
    </details>
  );
}

function LlmModelSelector({
  options,
  activeOption,
  disabled,
  onSelect,
}: {
  options: LlmChoiceOption[];
  activeOption: LlmChoiceOption | null;
  disabled: boolean;
  onSelect: (key: string) => void;
}) {
  if (options.length === 0 || !activeOption) return null;
  return (
    <label className="row" style={{ gap: "6px", flex: "1 1 220px", minInlineSize: 0 }}>
      <span className="field__label" style={{ whiteSpace: "nowrap" }}>
        Модель:
      </span>
      <select
        className="select"
        aria-label="Выбор модели LLM"
        style={{ minBlockSize: "28px", fontSize: "var(--text-xs)", paddingBlock: "2px" }}
        value={activeOption.key}
        disabled={disabled}
        onChange={(e) => onSelect(e.target.value)}
      >
        {options.map((opt) => (
          <option key={opt.key} value={opt.key} disabled={!opt.ready}>
            {opt.label}
          </option>
        ))}
      </select>
    </label>
  );
}

interface IncidentLlmPanelProps {
  incidentId: number;
  onDraftSuppression: (draft: LlmSuppressionDraftResponse) => void;
  onLatestAnalysisChange?: (analysis: LlmIncidentAnalysisItem | null) => void;
}

export function IncidentLlmPanel({
  incidentId,
  onDraftSuppression,
  onLatestAnalysisChange,
}: IncidentLlmPanelProps) {
  const { timeZone } = usePreferences();
  const [llmStatus, setLlmStatus] = useState<LlmStatusInfo | null>(null);
  const [items, setItems] = useState<LlmIncidentAnalysisItem[]>([]);
  const [loadingList, setLoadingList] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);
  const [drafting, setDrafting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastDraftSummary, setLastDraftSummary] = useState<{
    profile: string;
    promptSummary: Record<string, unknown>;
  } | null>(null);

  const { options, activeOption, selectOption } = useLlmChoice(llmStatus);

  const loadHistory = useCallback(
    async (signal?: AbortSignal) => {
      setLoadingList(true);
      setError(null);
      try {
        const res = await api.listIncidentLlmAnalyses(incidentId, signal);
        setItems(res.items);
        setLlmStatus(res.llm);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setError(err instanceof ApiError ? err.detail : "Не удалось загрузить историю LLM-разборов.");
      } finally {
        setLoadingList(false);
      }
    },
    [incidentId],
  );

  useEffect(() => {
    setLastDraftSummary(null);
    const ac = new AbortController();
    void loadHistory(ac.signal);
    return () => ac.abort();
  }, [loadHistory]);

  const handleAnalyze = async (force = false) => {
    setError(null);
    setAnalyzing(true);
    try {
      const result = await api.analyzeIncidentLlm(incidentId, {
        force,
        profile: activeOption?.profile,
        model: activeOption?.model,
      });
      setItems((prev) => [result, ...prev.filter((x) => x.id !== result.id)]);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Ошибка запроса к LLM.");
    } finally {
      setAnalyzing(false);
    }
  };

  const handleDraft = async () => {
    setError(null);
    setDrafting(true);
    try {
      const res = await api.draftIncidentSuppressionLlm(incidentId, {
        profile: activeOption?.profile,
        model: activeOption?.model,
      });
      setLastDraftSummary({ profile: res.profile, promptSummary: res.prompt_summary });
      onDraftSuppression(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Не удалось сформировать черновик подавления.");
    } finally {
      setDrafting(false);
    }
  };

  // Показываем кэш выбранной модели, если есть, иначе последний доступный разбор
  const matchedForSelected = activeOption
    ? items.find((x) => x.profile === activeOption.profile && x.provider_model === activeOption.model) ?? null
    : null;
  const displayed = matchedForSelected ?? items[0] ?? null;

  useEffect(() => {
    onLatestAnalysisChange?.(displayed);
  }, [displayed, onLatestAnalysisChange]);
  const effectiveReady = activeOption ? activeOption.ready : Boolean(llmStatus?.ready);
  const effectiveReason = activeOption && !activeOption.ready ? activeOption.reason : llmStatus?.reason;
  const displayProfile = activeOption?.profile ?? llmStatus?.profile ?? "cloud-redacted";

  return (
    <div className="llm-panel stack-sm">
      <div className="row row--between" style={{ gap: "8px", flexWrap: "wrap" }}>
        <div className="row" style={{ gap: "6px" }}>
          <Bot size={15} aria-hidden="true" style={{ color: "var(--accent)" }} />
          <strong style={{ fontSize: "var(--text-sm)" }}>LLM-помощник триажа</strong>
          {llmStatus && <LlmProfileBadge profile={displayProfile} />}
        </div>
        {items.length > 1 && (
          <span className="badge badge--neutral" title="В кэше БД есть разборы от нескольких моделей">
            В кэше: {items.length}
          </span>
        )}
      </div>

      <div style={{ fontSize: "var(--text-xs)", color: "var(--text-secondary)" }}>
        Запускается строго по кнопке. Подсказка аналитику — не изменяет статус инцидента и не создаёт правил
        автоматически.
      </div>

      {llmStatus && !effectiveReady && (
        <div className="banner" style={{ padding: "8px 10px" }}>
          <ShieldAlert size={15} className="banner__icon" aria-hidden="true" />
          <div className="banner__text" style={{ fontSize: "var(--text-xs)" }}>
            {effectiveReason ?? "LLM-слой не активен."}
          </div>
        </div>
      )}

      <LlmModelSelector
        options={options}
        activeOption={activeOption}
        disabled={analyzing || drafting}
        onSelect={selectOption}
      />

      <div className="row" style={{ gap: "6px", flexWrap: "wrap" }}>
        <button
          type="button"
          className="btn btn--sm btn--primary"
          disabled={!effectiveReady || analyzing || drafting}
          onClick={() => void handleAnalyze(false)}
        >
          <Sparkles size={13} aria-hidden="true" />
          {analyzing
            ? "Анализ…"
            : matchedForSelected
              ? "Показать из кэша"
              : "Разобрать с LLM"}
        </button>

        {matchedForSelected && effectiveReady && (
          <button
            type="button"
            className="btn btn--sm"
            disabled={analyzing || drafting}
            onClick={() => void handleAnalyze(true)}
            title="Выполнить новый запрос к выбранной модели в обход кэша"
          >
            <RefreshCw size={12} aria-hidden="true" />
            Пересчитать
          </button>
        )}

        <button
          type="button"
          className="btn btn--sm"
          disabled={!effectiveReady || analyzing || drafting}
          onClick={() => void handleDraft()}
          title="Подготовить черновик правила подавления в модальном окне без сохранения в БД"
        >
          <FileText size={13} aria-hidden="true" />
          {drafting ? "Готовлю черновик…" : "Черновик подавления"}
        </button>
      </div>

      {error && (
        <div className="banner banner--danger" role="alert" style={{ padding: "8px 10px" }}>
          <div className="banner__text" style={{ fontSize: "var(--text-xs)" }}>
            {error}
          </div>
        </div>
      )}

      {loadingList && !displayed ? (
        <div style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>Загрузка кэша LLM…</div>
      ) : displayed ? (
        <div className="llm-result stack-sm">
          <div className="row row--between" style={{ gap: "6px", flexWrap: "wrap" }}>
            <div className="row" style={{ gap: "6px", flexWrap: "wrap" }}>
              {displayed.structured?.verdict && <LlmVerdictBadge verdict={displayed.structured.verdict} />}
              <LlmTriageBadge label={displayed.triage_label} />
              {displayed.structured?.confidence && (
                <span className="badge badge--neutral">
                  Уверенность: {CONFIDENCE_LABELS_RU[displayed.structured.confidence] ?? displayed.structured.confidence}
                </span>
              )}
              {displayed.structured?.recommended_action && (
                <span className="badge badge--neutral">
                  {ACTION_LABELS_RU[displayed.structured.recommended_action] ?? displayed.structured.recommended_action}
                </span>
              )}
            </div>
            <span style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
              {displayed.cached ? "из кэша · " : ""}
              {displayed.provider_model} ({displayed.profile === "local-detailed" ? "локально" : "облако"}) ·{" "}
              {formatDateTime(displayed.created_at, timeZone)}
            </span>
          </div>

          {displayed.structured?.verdict_rationale && (
            <div className="banner" style={{ padding: "8px 10px" }}>
              <div className="banner__text" style={{ fontSize: "var(--text-xs)" }}>
                <strong>Обоснование гипотезы LLM (решение за аналитиком):</strong>{" "}
                {displayed.structured.verdict_rationale}
              </div>
            </div>
          )}

          <p style={{ fontSize: "var(--text-sm)", margin: 0 }}>
            {displayed.structured?.summary ?? displayed.response_text}
          </p>

          {displayed.structured &&
            ((displayed.structured.arguments_true_positive?.length ?? 0) > 0 ||
              (displayed.structured.arguments_false_positive?.length ?? 0) > 0) && (
              <div className="grid-2" style={{ gap: "10px" }}>
                {(displayed.structured.arguments_true_positive?.length ?? 0) > 0 && (
                  <div className="stack-xs">
                    <span className="field__label">За истинную тревогу (TP)</span>
                    <ul className="llm-list">
                      {displayed.structured.arguments_true_positive!.map((line, idx) => (
                        <li key={idx}>{line}</li>
                      ))}
                    </ul>
                  </div>
                )}
                {(displayed.structured.arguments_false_positive?.length ?? 0) > 0 && (
                  <div className="stack-xs">
                    <span className="field__label">За ложное срабатывание (FP)</span>
                    <ul className="llm-list">
                      {displayed.structured.arguments_false_positive!.map((line, idx) => (
                        <li key={idx}>{line}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}

          {displayed.structured && displayed.structured.why_triggered.length > 0 && (
            <div className="stack-xs">
              <span className="field__label">Почему сработало</span>
              <ul className="llm-list">
                {displayed.structured.why_triggered.map((line, idx) => (
                  <li key={idx}>{line}</li>
                ))}
              </ul>
            </div>
          )}

          {displayed.structured && displayed.structured.next_checks.length > 0 && (
            <div className="stack-xs">
              <span className="field__label">Что проверить аналитику</span>
              <ul className="llm-list">
                {displayed.structured.next_checks.map((line, idx) => (
                  <li key={idx}>{line}</li>
                ))}
              </ul>
            </div>
          )}

          <PromptSummaryDisclosure summary={displayed.prompt_summary} profile={displayed.profile} />
        </div>
      ) : null}

      {lastDraftSummary && (
        <PromptSummaryDisclosure
          summary={lastDraftSummary.promptSummary}
          profile={lastDraftSummary.profile}
          label="Что отправлено в LLM для черновика подавления"
        />
      )}
    </div>
  );
}

interface LlmReportPanelProps {
  mode: "actor" | "period";
  principalKey?: string;
  dataset?: string;
  title?: string;
  subtitle?: string;
}

export function LlmReportPanel({
  mode,
  principalKey,
  dataset = "own",
  title,
  subtitle,
}: LlmReportPanelProps) {
  const { timeZone } = usePreferences();
  const [period, setPeriod] = useState<LlmPeriodKey>("post_cut");
  const [llmStatus, setLlmStatus] = useState<LlmStatusInfo | null>(null);
  const [items, setItems] = useState<LlmReportItem[]>([]);
  const [loadingList, setLoadingList] = useState(true);
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [exportRedacted, setExportRedacted] = useState(true);

  const { options, activeOption, selectOption } = useLlmChoice(llmStatus);

  const loadReports = useCallback(
    async (signal?: AbortSignal) => {
      if (mode === "actor" && !principalKey) return;
      setLoadingList(true);
      setError(null);
      try {
        const res =
          mode === "actor"
            ? await api.listActorLlmSummaries(principalKey!, signal)
            : await api.listPeriodLlmSummaries(period, dataset, signal);
        setItems(res.items);
        setLlmStatus(res.llm);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setError(err instanceof ApiError ? err.detail : "Не удалось загрузить кэшированные LLM-сводки.");
      } finally {
        setLoadingList(false);
      }
    },
    [mode, principalKey, period, dataset],
  );

  useEffect(() => {
    const ac = new AbortController();
    void loadReports(ac.signal);
    return () => ac.abort();
  }, [loadReports]);

  const handleGenerate = async (force = false) => {
    if (mode === "actor" && !principalKey) return;
    setError(null);
    setGenerating(true);
    try {
      const reqOpts = {
        force,
        profile: activeOption?.profile,
        model: activeOption?.model,
      };
      const report =
        mode === "actor"
          ? await api.createActorLlmSummary(principalKey!, dataset, reqOpts)
          : await api.createPeriodLlmSummary(period, dataset, reqOpts);
      setItems((prev) => [report, ...prev.filter((x) => x.id !== report.id)]);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Не удалось сформировать LLM-сводку.");
    } finally {
      setGenerating(false);
    }
  };

  const matchedForSelected = activeOption
    ? items.find((x) => x.profile === activeOption.profile && x.provider_model === activeOption.model) ?? null
    : null;
  const displayed = matchedForSelected ?? items[0] ?? null;
  const effectiveReady = activeOption ? activeOption.ready : Boolean(llmStatus?.ready);
  const effectiveReason = activeOption && !activeOption.ready ? activeOption.reason : llmStatus?.reason;
  const displayProfile = activeOption?.profile ?? llmStatus?.profile ?? "cloud-redacted";

  return (
    <div className="llm-panel stack-sm">
      <div className="row row--between" style={{ gap: "8px", flexWrap: "wrap" }}>
        <div>
          <div className="row" style={{ gap: "6px", flexWrap: "wrap" }}>
            <Bot size={15} aria-hidden="true" style={{ color: "var(--accent)" }} />
            <strong style={{ fontSize: "var(--text-sm)" }}>
              {title ?? (mode === "actor" ? "LLM-сводка по субъекту" : "LLM-сводка состояния за период")}
            </strong>
            {llmStatus && <LlmProfileBadge profile={displayProfile} />}
            {items.length > 1 && (
              <span className="badge badge--neutral" title="В кэше БД есть сводки от нескольких моделей">
                В кэше: {items.length}
              </span>
            )}
          </div>
          {subtitle && (
            <div style={{ fontSize: "var(--text-xs)", color: "var(--text-secondary)", marginBlockStart: "2px" }}>
              {subtitle}
            </div>
          )}
        </div>

        {mode === "period" && (
          <div className="segmented" role="group" aria-label="Период LLM-сводки">
            {PERIOD_LABELS.map((p) => (
              <button
                key={p.value}
                type="button"
                className={`segmented__btn ${period === p.value ? "is-active" : ""}`}
                onClick={() => setPeriod(p.value)}
              >
                {p.label}
              </button>
            ))}
          </div>
        )}
      </div>

      <div className="row" style={{ gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
        <LlmModelSelector
          options={options}
          activeOption={activeOption}
          disabled={generating}
          onSelect={selectOption}
        />
        <button
          type="button"
          className="btn btn--sm btn--primary"
          disabled={!effectiveReady || generating}
          onClick={() => void handleGenerate(false)}
        >
          <Sparkles size={13} aria-hidden="true" />
          {generating
            ? "Формирование…"
            : matchedForSelected
              ? "Показать из кэша"
              : "Сформировать сводку"}
        </button>
        {matchedForSelected && effectiveReady && (
          <button
            type="button"
            className="btn btn--sm"
            disabled={generating}
            onClick={() => void handleGenerate(true)}
          >
            <RefreshCw size={12} aria-hidden="true" />
            Пересчитать
          </button>
        )}
      </div>

      {llmStatus && !effectiveReady && (
        <div className="banner" style={{ padding: "8px 10px" }}>
          <ShieldAlert size={15} className="banner__icon" aria-hidden="true" />
          <div className="banner__text" style={{ fontSize: "var(--text-xs)" }}>
            {effectiveReason ?? "LLM-слой не активен."}
          </div>
        </div>
      )}

      {error && (
        <div className="banner banner--danger" role="alert" style={{ padding: "8px 10px" }}>
          <div className="banner__text" style={{ fontSize: "var(--text-xs)" }}>
            {error}
          </div>
        </div>
      )}

      {loadingList && !displayed ? (
        <div style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>Проверка кэша сводок…</div>
      ) : displayed ? (
        <div className="llm-result stack-sm">
          <div className="row row--between" style={{ gap: "6px", flexWrap: "wrap" }}>
            <div className="row" style={{ gap: "6px", flexWrap: "wrap" }}>
              {displayed.structured?.risk_level && <LlmRiskBadge level={displayed.structured.risk_level} />}
              {displayed.structured?.alert_quality_verdict && (
                <LlmAlertQualityBadge verdict={displayed.structured.alert_quality_verdict} />
              )}
              {displayed.structured?.confidence && (
                <span className="badge badge--neutral">
                  Уверенность: {CONFIDENCE_LABELS_RU[displayed.structured.confidence] ?? displayed.structured.confidence}
                </span>
              )}
              <strong style={{ fontSize: "var(--text-sm)" }}>
                {displayed.structured?.headline ?? "Аналитическая сводка"}
              </strong>
            </div>
            <span style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
              {displayed.cached ? "из кэша · " : ""}
              {displayed.provider_model} ({displayed.profile === "local-detailed" ? "локально" : "облако"}) ·{" "}
              {formatDateTime(displayed.created_at, timeZone)}
            </span>
          </div>

          {displayed.structured?.verdict_rationale && (
            <div className="banner" style={{ padding: "8px 10px" }}>
              <div className="banner__text" style={{ fontSize: "var(--text-xs)" }}>
                <strong>Оценка качества тревог (гипотеза LLM):</strong> {displayed.structured.verdict_rationale}
              </div>
            </div>
          )}

          <p style={{ fontSize: "var(--text-sm)", margin: 0 }}>
            {displayed.structured?.summary ?? displayed.response_text}
          </p>

          {displayed.structured && displayed.structured.key_findings.length > 0 && (
            <div className="stack-xs">
              <span className="field__label">Ключевые наблюдения</span>
              <ul className="llm-list">
                {displayed.structured.key_findings.map((line, idx) => (
                  <li key={idx}>{line}</li>
                ))}
              </ul>
            </div>
          )}

          {displayed.structured && displayed.structured.recommendations.length > 0 && (
            <div className="stack-xs">
              <span className="field__label">Рекомендации аналитику</span>
              <ul className="llm-list">
                {displayed.structured.recommendations.map((line, idx) => (
                  <li key={idx}>{line}</li>
                ))}
              </ul>
            </div>
          )}

          <div className="row row--between" style={{ gap: "8px", flexWrap: "wrap" }}>
            <label className="row" style={{ gap: "6px", fontSize: "var(--text-xs)", color: "var(--text-secondary)" }}>
              <input
                type="checkbox"
                checked={exportRedacted}
                onChange={(e) => setExportRedacted(e.target.checked)}
              />
              Обезличить при экспорте
            </label>
            <div className="row" style={{ gap: "6px" }}>
              <button
                type="button"
                className="btn btn--sm"
                onClick={() => {
                  const md = formatLlmReportMarkdown(displayed, { redacted: exportRedacted });
                  const slug = displayed.report_type === "actor_summary" ? "actor-summary" : `period-${period}`;
                  triggerTextDownload(`trailsentinel-${slug}.md`, md, "text/markdown;charset=utf-8");
                }}
              >
                <Download size={12} aria-hidden="true" />
                Экспорт .md
              </button>
              <button
                type="button"
                className="btn btn--sm"
                onClick={() => {
                  const slug = displayed.report_type === "actor_summary" ? "actor-summary" : `period-${period}`;
                  const payload = {
                    exported_at: new Date().toISOString(),
                    redacted: exportRedacted,
                    report_type: displayed.report_type,
                    profile: displayed.profile,
                    provider_model: displayed.provider_model,
                    created_at: displayed.created_at,
                    structured: displayed.structured,
                  };
                  triggerTextDownload(
                    `trailsentinel-${slug}.json`,
                    JSON.stringify(payload, null, 2) + "\n",
                    "application/json;charset=utf-8",
                  );
                }}
              >
                <Download size={12} aria-hidden="true" />
                Экспорт .json
              </button>
            </div>
          </div>

          <PromptSummaryDisclosure summary={displayed.prompt_summary} profile={displayed.profile} />
        </div>
      ) : (
        <div style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
          Кэшированной сводки ещё нет. Выберите модель и нажмите «Сформировать сводку».
        </div>
      )}
    </div>
  );
}
