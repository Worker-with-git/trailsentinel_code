import { useMemo, useState } from "react";
import { ArrowDownRight, ExternalLink, Layers, ShieldAlert, Sparkles } from "lucide-react";
import type { SessionScoreSummary, WindowExplanationItem } from "../api/types";
import { FEATURE_GROUP_INFO, RULE_INFO, formatScore } from "../utils/format";
import { PriorityBadge, TierBadge } from "./Badges";
import { ScoreGauge } from "./ScoreGauge";

interface SessionXRayProps {
  score: SessionScoreSummary | null;
  compact?: boolean;
  onJumpToEvent?: (eventId: string) => void;
}

function isSafeHttpUrl(url: string | null | undefined): boolean {
  if (!url) return false;
  try {
    const u = new URL(url);
    return u.protocol === "https:" || u.protocol === "http:";
  } catch {
    return false;
  }
}

export function SessionXRay({ score, compact = false, onJumpToEvent }: SessionXRayProps) {
  const windowsList = score?.windows?.windows ?? [];
  const defaultWindowIdx = useMemo(() => {
    if (windowsList.length === 0) return 0;
    let bestIdx = 0;
    let bestVal = -Infinity;
    for (let i = 0; i < windowsList.length; i++) {
      if (windowsList[i].lstm_mean > bestVal) {
        bestVal = windowsList[i].lstm_mean;
        bestIdx = i;
      }
    }
    return bestIdx;
  }, [windowsList]);

  const [selectedWinIdx, setSelectedWinIdx] = useState<number>(defaultWindowIdx);
  const [contribMetric, setContribMetric] = useState<"mean_reconstruction" | "max_reconstruction">(
    "mean_reconstruction",
  );

  if (!score) {
    return (
      <div className="banner banner--info">
        <div className="banner__text">
          Сессия ещё не оценена фоновым worker (или относится к набору, не обрабатываемому по умолчанию).
        </div>
      </div>
    );
  }

  if (score.skipped_empty) {
    return (
      <div className="banner">
        <div>
          <div className="banner__title">Пропущена фильтром direct</div>
          <div className="banner__text">
            В сессии {score.event_count} событий, но после фильтрации фоновых/служебных вызовов (вариант{" "}
            <code>direct</code>) осталось 0 событий для модели — тревога не формируется.
          </div>
        </div>
      </div>
    );
  }

  const safeIdx = selectedWinIdx < windowsList.length ? selectedWinIdx : defaultWindowIdx;
  const activeWindow: WindowExplanationItem | null = windowsList[safeIdx] ?? null;

  const rawGroups = activeWindow?.contributions?.[contribMetric] ??
    activeWindow?.contributions?.mean_reconstruction ??
    null;

  const contribRows = useMemo(() => {
    if (!rawGroups) return [];
    const entries = Object.entries(rawGroups).map(([key, val]) => ({
      key,
      value: Number.isFinite(val) ? Math.max(0, val) : 0,
      info: FEATURE_GROUP_INFO[key] ?? { label: key, desc: "" },
    }));
    const total = entries.reduce((acc, item) => acc + item.value, 0);
    return entries
      .map((item) => ({
        ...item,
        share: total > 0 ? item.value / total : 0,
      }))
      .sort((a, b) => b.value - a.value);
  }, [rawGroups]);

  const rules = score.rules_detail;

  return (
    <div className="stack-md">
      <div className="card">
        <div className="card__header">
          <div className="card__title">
            <Sparkles size={16} aria-hidden="true" />
            Объяснение связки моделей (direct)
          </div>
          <div className="row">
            <PriorityBadge priority={score.priority} />
            <TierBadge tier={score.threshold_tier} />
          </div>
        </div>
        <div className="card__body stack-md">
          {score.priority_explanation && (
            <div className={`banner ${score.priority === "high" ? "banner--danger" : score.priority === "medium" ? "banner--warning" : "banner--info"}`}>
              <div>
                <div className="banner__title">Почему сформирован такой приоритет</div>
                <div className="banner__text">{score.priority_explanation}</div>
              </div>
            </div>
          )}

          <div className={compact ? "stack-md" : "grid-2"}>
            <ScoreGauge
              label="LSTM-AE"
              subtitle="mean_reconstruction"
              value={score.lstm_mean}
              maxValue={score.lstm_max}
              thr01={score.lstm_thr_01}
              thr005={score.lstm_thr_005}
              alert01={score.lstm_alert_01}
              alert005={score.lstm_alert_005}
            />
            <ScoreGauge
              label="Марков-1"
              subtitle="mean_nll"
              value={score.markov_mean}
              maxValue={score.markov_max}
              thr01={score.markov_thr_01}
              thr005={score.markov_thr_005}
              alert01={score.markov_alert_01}
              alert005={score.markov_alert_005}
            />
          </div>

          <div className="row" style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)", minInlineSize: 0 }}>
            <span>
              Событий в модели: <strong className="num">{score.filtered_event_count}</strong> из{" "}
              <strong className="num">{score.event_count}</strong>
            </span>
            {score.signature_summary && (
              <span style={{ minInlineSize: 0, overflowWrap: "anywhere" }}>
                · Сигнатура: <code style={{ overflowWrap: "anywhere", wordBreak: "break-word" }}>{score.signature_summary}</code>
              </span>
            )}
          </div>
        </div>
      </div>

      {activeWindow && (
        <div className="card">
          <div className="card__header">
            <div>
              <div className="card__title">
                <Layers size={16} aria-hidden="true" />
                Окна {score.windows?.size ?? 64}/{score.windows?.step ?? 32} и вклад 8 групп признаков LSTM-AE
              </div>
              <div className="card__subtitle">
                Окно #{activeWindow.index + 1} (события {activeWindow.start + 1}–{activeWindow.end} в отфильтрованной последовательности)
              </div>
            </div>

            <div className="segmented" role="group" aria-label="Метрика разложения">
              <button
                type="button"
                className={`segmented__btn ${contribMetric === "mean_reconstruction" ? "is-active" : ""}`}
                onClick={() => setContribMetric("mean_reconstruction")}
              >
                Средняя по окну
              </button>
              <button
                type="button"
                className={`segmented__btn ${contribMetric === "max_reconstruction" ? "is-active" : ""}`}
                onClick={() => setContribMetric("max_reconstruction")}
              >
                Пиковое событие
              </button>
            </div>
          </div>

          <div className="card__body stack-md">
            {windowsList.length > 1 && (
              <div className="stack-sm">
                <div style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
                  Выберите окно для просмотра его вклада (пиковое окно выделено по умолчанию):
                </div>
                <div className="window-strip">
                  {windowsList.map((w, i) => {
                    const isAlert =
                      (score.lstm_thr_01 !== null && w.lstm_mean > score.lstm_thr_01) ||
                      (score.markov_thr_01 !== null && w.markov_mean > score.markov_thr_01);
                    return (
                      <button
                        key={w.index}
                        type="button"
                        className={`window-pill ${i === safeIdx ? "is-selected" : ""} ${isAlert ? "window-pill--alert" : ""}`}
                        onClick={() => setSelectedWinIdx(i)}
                      >
                        <strong>
                          Окно {w.index + 1} [{w.start + 1}..{w.end}]
                        </strong>
                        <span className="mono num" style={{ color: "var(--text-secondary)" }}>
                          LSTM {formatScore(w.lstm_mean, 3)} · M1 {formatScore(w.markov_mean, 2)}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="banner">
              <div style={{ flex: 1 }}>
                <div className="banner__title">
                  Пик ошибки в окне: позиция #{activeWindow.max_event_index + 1} —{" "}
                  <code>{activeWindow.max_event_token}</code>
                </div>
                <div className="banner__text">
                  Ошибка окна: LSTM-AE mean {formatScore(activeWindow.lstm_mean, 4)} / max{" "}
                  {formatScore(activeWindow.lstm_max, 4)} · Марков-1 mean {formatScore(activeWindow.markov_mean, 4)} ·
                  event_id: <code>{activeWindow.max_event_id}</code>
                </div>
              </div>
              {onJumpToEvent && (
                <button
                  type="button"
                  className="btn btn--sm btn--primary"
                  onClick={() => onJumpToEvent(activeWindow.max_event_id)}
                >
                  <ArrowDownRight size={14} aria-hidden="true" />
                  К пику в таймлайне
                </button>
              )}
            </div>

            <div className="contrib-list" aria-label="Вклад 8 групп признаков в ошибку реконструкции">
              {contribRows.map((row, idx) => (
                <div key={row.key} className="contrib-row" title={row.info.desc}>
                  <span className="contrib-row__label">{row.info.label}</span>
                  <div className="contrib-row__bar">
                    <div
                      className={`contrib-row__fill ${idx === 0 && row.share >= 0.25 ? "contrib-row__fill--top" : ""}`}
                      style={{ inlineSize: `${Math.max(1, row.share * 100)}%` }}
                    />
                  </div>
                  <span className="contrib-row__val">
                    {(row.share * 100).toFixed(1)} %
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      <div className="card">
        <div className="card__header">
          <div className="card__title">
            <ShieldAlert size={16} aria-hidden="true" />
            Эвристические правила (R1–R3)
          </div>
          <div className="row">
            <span className={`badge ${score.r1_alert ? "badge--high" : ""}`}>R1: {score.r1_count}</span>
            <span className={`badge ${score.r2_alert ? "badge--medium" : ""}`}>R2: {score.r2_count}</span>
            <span className={`badge ${score.r3_alert ? "badge--info" : ""}`}>R3: {score.r3_count}</span>
          </div>
        </div>
        <div className="card__body stack-md">
          <div className={compact ? "stack-sm" : "kv-grid"}>
            <div className="kv-item">
              <span className="kv-item__k">{RULE_INFO.r1.title}</span>
              <span className="kv-item__v">
                {score.r1_alert ? (
                  <strong style={{ color: "var(--danger)" }}>Сработало ({score.r1_count})</strong>
                ) : (
                  <span style={{ color: "var(--text-muted)" }}>Не сработало (0)</span>
                )}
              </span>
              {rules?.r1.tokens && rules.r1.tokens.length > 0 && (
                <div className="row" style={{ marginBlockStart: "4px" }}>
                  {rules.r1.tokens.slice(0, 8).map((tok) => (
                    <code key={tok} className="badge badge--high">
                      {tok}
                    </code>
                  ))}
                </div>
              )}
            </div>

            <div className="kv-item">
              <span className="kv-item__k">{RULE_INFO.r2.title}</span>
              <span className="kv-item__v">
                {score.r2_alert ? (
                  <strong style={{ color: "var(--warning)" }}>Сработало ({score.r2_count})</strong>
                ) : (
                  <span style={{ color: "var(--text-muted)" }}>Не сработало ({score.r2_count})</span>
                )}
              </span>
              {rules?.r2.tokens && rules.r2.tokens.length > 0 && (
                <div className="row" style={{ marginBlockStart: "4px" }}>
                  {rules.r2.tokens.slice(0, 8).map((tok) => (
                    <code key={tok} className="badge badge--medium">
                      {tok}
                    </code>
                  ))}
                </div>
              )}
            </div>

            <div className="kv-item">
              <span className="kv-item__k">{RULE_INFO.r3.title}</span>
              <span className="kv-item__v">
                {score.r3_alert ? (
                  <strong style={{ color: "var(--info)" }}>Найдено ({score.r3_count})</strong>
                ) : (
                  <span style={{ color: "var(--text-muted)" }}>Нет (0)</span>
                )}
              </span>
            </div>
          </div>

          {rules?.r3.tokens && rules.r3.tokens.length > 0 && (
            <div className="stack-sm">
              <div style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
                Чувствительные вызовы R3 (со ссылками на справочники AWS/MITRE):
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Токен</th>
                      <th>Категория</th>
                      <th>Кол-во</th>
                      <th>Источники</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rules.r3.tokens.map((item) => (
                      <tr key={item.token}>
                        <td>
                          <code>{item.token}</code>
                        </td>
                        <td>{item.category}</td>
                        <td className="num">{item.count}</td>
                        <td>
                          <div className="row">
                            {item.sources.map((src) =>
                              isSafeHttpUrl(src.url) ? (
                                <a
                                  key={src.id}
                                  href={src.url}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="badge badge--accent"
                                  title={src.title}
                                >
                                  {src.id}
                                  <ExternalLink size={10} aria-hidden="true" />
                                </a>
                              ) : (
                                <span key={src.id} className="badge">
                                  {src.id}
                                </span>
                              ),
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
