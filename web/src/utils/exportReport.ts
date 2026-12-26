import type {
  IncidentDetailResponse,
  LlmIncidentAnalysisItem,
  LlmReportItem,
} from "../api/types";
import { defaultPrincipalLabel } from "./format";

function redactArnOrId(raw: string): string {
  return raw
    .replace(/arn:aws[a-z-]*:[^\s,"')]+/gi, "<redacted_arn>")
    .replace(/\b\d{12}\b/g, "<redacted_account>")
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, "<redacted_ip>");
}

const VERDICT_RU: Record<string, string> = {
  likely_true_positive: "Вероятно истинная тревога",
  likely_false_positive: "Вероятно ложное срабатывание",
  inconclusive: "Недостаточно данных",
  mostly_false_positive: "Преимущественно ложные тревоги",
  mixed_needs_review: "Смешанная картина (нужна проверка)",
  no_incidents: "Инцидентов нет",
};

export function buildIncidentExportObject(
  incident: IncidentDetailResponse,
  analysis: LlmIncidentAnalysisItem | null,
  options: { redacted?: boolean } = {},
): Record<string, unknown> {
  const red = Boolean(options.redacted);
  const actorDisplay = red
    ? "actor_redacted"
    : (incident.actor_display_name ?? defaultPrincipalLabel(incident.actor_key));
  const actorKey = red ? "<redacted_arn>" : incident.actor_key;
  const sigSummary = red && incident.signature_summary
    ? redactArnOrId(incident.signature_summary)
    : incident.signature_summary;

  return {
    exported_at: new Date().toISOString(),
    redacted: red,
    incident: {
      id: incident.id,
      dataset: incident.dataset,
      session_id: red ? "<redacted_session>" : incident.session_id,
      actor_display_name: actorDisplay,
      actor_key: actorKey,
      priority: incident.priority,
      priority_reason: incident.priority_reason,
      priority_explanation: incident.priority_explanation,
      threshold_tier: incident.threshold_tier,
      status: incident.status,
      session_started_at: incident.session_started_at,
      signature_summary: sigSummary,
      analyst_note: red ? null : incident.analyst_note,
    },
    score: incident.score
      ? {
          event_count: incident.score.event_count,
          filtered_event_count: incident.score.filtered_event_count,
          lstm_mean: incident.score.lstm_mean,
          lstm_thr_01: incident.score.lstm_thr_01,
          lstm_thr_005: incident.score.lstm_thr_005,
          markov_mean: incident.score.markov_mean,
          markov_thr_01: incident.score.markov_thr_01,
          markov_thr_005: incident.score.markov_thr_005,
          r1_count: incident.score.r1_count,
          r2_count: incident.score.r2_count,
          r3_count: incident.score.r3_count,
        }
      : null,
    llm_analysis: analysis
      ? {
          profile: analysis.profile,
          provider_model: analysis.provider_model,
          triage_label: analysis.triage_label,
          created_at: analysis.created_at,
          structured: analysis.structured,
        }
      : null,
  };
}

export function formatIncidentMarkdown(
  incident: IncidentDetailResponse,
  analysis: LlmIncidentAnalysisItem | null,
  options: { redacted?: boolean } = {},
): string {
  const red = Boolean(options.redacted);
  const actorDisplay = red
    ? "actor_redacted"
    : (incident.actor_display_name ?? defaultPrincipalLabel(incident.actor_key));
  const actorKey = red ? "<redacted_arn>" : incident.actor_key;
  const sig = red && incident.signature_summary
    ? redactArnOrId(incident.signature_summary)
    : (incident.signature_summary ?? "—");

  const lines: string[] = [
    `# Отчёт по инциденту TrailSentinel #${incident.id}`,
    "",
    `- **Дата экспорта (UTC):** ${new Date().toISOString()}`,
    `- **Режим экспорта:** ${red ? "обезличенный" : "полный локальный"}`,
    `- **Приоритет:** ${incident.priority} (${incident.priority_explanation ?? incident.priority_reason ?? "—"})`,
    `- **Статус триажа:** ${incident.status}`,
    `- **Субъект:** ${actorDisplay} (\`${actorKey}\`)`,
    `- **Начало сессии (UTC):** ${incident.session_started_at ?? "—"}`,
    `- **Сигнатура:** \`${sig}\``,
  ];

  if (!red && incident.analyst_note) {
    lines.push(`- **Заметка аналитика:** ${incident.analyst_note}`);
  }

  if (incident.score) {
    const s = incident.score;
    lines.push(
      "",
      "## Оценки связки моделей S4",
      "",
      `- **LSTM-AE (mean):** ${s.lstm_mean?.toFixed(4) ?? "—"} (пороги 1 %: ${s.lstm_thr_01?.toFixed(4) ?? "—"} / 0,5 %: ${s.lstm_thr_005?.toFixed(4) ?? "—"})`,
      `- **Марков-1 (mean NLL):** ${s.markov_mean?.toFixed(4) ?? "—"} (пороги 1 %: ${s.markov_thr_01?.toFixed(4) ?? "—"} / 0,5 %: ${s.markov_thr_005?.toFixed(4) ?? "—"})`,
      `- **Правила:** R1=${s.r1_count}, R2=${s.r2_count}, R3=${s.r3_count}`,
      `- **Событий в сессии:** ${s.event_count} (после фильтра direct: ${s.filtered_event_count})`,
    );
  }

  if (analysis?.structured) {
    const st = analysis.structured;
    lines.push(
      "",
      `## Гипотеза LLM (${analysis.provider_model}, ${analysis.profile})`,
      "",
      `- **Вердикт:** ${st.verdict ? (VERDICT_RU[st.verdict] ?? st.verdict) : analysis.triage_label} (уверенность: ${st.confidence})`,
      `- **Краткий вывод:** ${st.summary}`,
    );
    if (st.verdict_rationale) {
      lines.push(`- **Обоснование вердикта:** ${st.verdict_rationale}`);
    }
    if (st.arguments_true_positive && st.arguments_true_positive.length > 0) {
      lines.push("", "### Аргументы за истинную тревогу", ...st.arguments_true_positive.map((x) => `- ${x}`));
    }
    if (st.arguments_false_positive && st.arguments_false_positive.length > 0) {
      lines.push("", "### Аргументы за ложное срабатывание", ...st.arguments_false_positive.map((x) => `- ${x}`));
    }
    if (st.next_checks.length > 0) {
      lines.push("", "### Что проверить аналитику", ...st.next_checks.map((x) => `- ${x}`));
    }
  }

  return lines.join("\n") + "\n";
}

export function formatLlmReportMarkdown(report: LlmReportItem, options: { redacted?: boolean } = {}): string {
  const red = Boolean(options.redacted);
  const st = report.structured;
  const target = red ? redactArnOrId(report.target_key) : report.target_key;
  const lines: string[] = [
    `# Аналитическая сводка TrailSentinel (${report.report_type === "actor_summary" ? "Субъект" : "Период"})`,
    "",
    `- **Цель:** \`${target}\``,
    `- **Модель:** ${report.provider_model} (${report.profile})`,
    `- **Сформировано (UTC):** ${report.created_at}`,
  ];
  if (st) {
    lines.push(
      `- **Заголовок:** ${st.headline}`,
      `- **Уровень риска:** ${st.risk_level}`,
    );
    if (st.alert_quality_verdict) {
      lines.push(
        `- **Оценка качества тревог (гипотеза LLM):** ${VERDICT_RU[st.alert_quality_verdict] ?? st.alert_quality_verdict}` +
          (st.confidence ? ` (уверенность: ${st.confidence})` : ""),
      );
    }
    if (st.verdict_rationale) {
      lines.push(`- **Обоснование:** ${st.verdict_rationale}`);
    }
    lines.push("", "## Вывод", "", st.summary);
    if (st.key_findings.length > 0) {
      lines.push("", "## Ключевые наблюдения", ...st.key_findings.map((x) => `- ${x}`));
    }
    if (st.recommendations.length > 0) {
      lines.push("", "## Рекомендации", ...st.recommendations.map((x) => `- ${x}`));
    }
  }
  return lines.join("\n") + "\n";
}

export function triggerTextDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
