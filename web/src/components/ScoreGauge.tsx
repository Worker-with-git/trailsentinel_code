import { formatScore } from "../utils/format";

interface ScoreGaugeProps {
  label: string;
  subtitle?: string;
  value: number | null;
  maxValue?: number | null;
  thr01: number | null;
  thr005: number | null;
  alert01: boolean;
  alert005: boolean;
}

export function ScoreGauge({
  label,
  subtitle,
  value,
  maxValue,
  thr01,
  thr005,
  alert01,
  alert005,
}: ScoreGaugeProps) {
  if (value === null || !Number.isFinite(value)) {
    return (
      <div className="gauge">
        <div className="gauge__head">
          <span className="gauge__name">{label}</span>
          <span className="gauge__val" style={{ color: "var(--text-muted)" }}>
            —
          </span>
        </div>
        <div className="gauge__legend">
          <span>Нет оценки (пустая сессия после фильтра direct)</span>
        </div>
      </div>
    );
  }

  const refMax = Math.max(
    value * 1.15,
    (thr005 ?? 0) * 1.35,
    (thr01 ?? 0) * 1.5,
    1e-6,
  );
  const clampPct = (v: number) => Math.max(2, Math.min(100, (v / refMax) * 100));

  const fillPct = clampPct(value);
  const thr01Pct = thr01 !== null && Number.isFinite(thr01) ? clampPct(thr01) : null;
  const thr005Pct = thr005 !== null && Number.isFinite(thr005) ? clampPct(thr005) : null;

  const fillClass = alert005
    ? "gauge__fill--strict"
    : alert01
      ? "gauge__fill--sensitive"
      : "gauge__fill--normal";

  const statusText = alert005
    ? "Превышен строгий порог 0,5 %"
    : alert01
      ? "Между порогами 1 % и 0,5 %"
      : "Ниже порога 1 % (в норме)";

  return (
    <div className="gauge">
      <div className="gauge__head">
        <div>
          <span className="gauge__name">{label}</span>
          {subtitle && (
            <span style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)", marginInlineStart: "6px" }}>
              {subtitle}
            </span>
          )}
        </div>
        <span
          className="gauge__val"
          style={{
            color: alert005 ? "var(--danger)" : alert01 ? "var(--warning)" : "var(--success)",
          }}
        >
          {formatScore(value, 4)}
        </span>
      </div>

      <div
        className="gauge__track"
        role="img"
        aria-label={`${label}: ${formatScore(value, 4)}. ${statusText}`}
      >
        <div className={`gauge__fill ${fillClass}`} style={{ inlineSize: `${fillPct}%` }} />
        {thr01Pct !== null && (
          <div
            className="gauge__marker gauge__marker--01"
            style={{ insetInlineStart: `${thr01Pct}%` }}
            title={`Порог 1 % (Чувствительный): ${formatScore(thr01, 4)}`}
          />
        )}
        {thr005Pct !== null && (
          <div
            className="gauge__marker gauge__marker--005"
            style={{ insetInlineStart: `${thr005Pct}%` }}
            title={`Порог 0,5 % (Строгий): ${formatScore(thr005, 4)}`}
          />
        )}
      </div>

      <div className="gauge__legend">
        <span>{statusText}</span>
        <span>
          1 %: {formatScore(thr01, 4)} · 0,5 %: {formatScore(thr005, 4)}
          {maxValue !== undefined && maxValue !== null ? ` · max: ${formatScore(maxValue, 3)}` : ""}
        </span>
      </div>
    </div>
  );
}
