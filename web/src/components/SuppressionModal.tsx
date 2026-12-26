import { useEffect, useState } from "react";
import { ApiError, api } from "../api/client";
import type { SuppressionRuleItem } from "../api/types";
import { DialogModal } from "./DialogModal";
import { ErrorBanner } from "./StateBlocks";

export interface SuppressionDraftNotice {
  shouldSuppress: boolean;
  cautionNote: string;
  profile: string;
  model: string;
}

interface SuppressionModalProps {
  open: boolean;
  onClose: () => void;
  initialActor?: string;
  initialSignature?: string;
  initialReason?: string;
  initialExpiresInDays?: number;
  draftNotice?: SuppressionDraftNotice | null;
  onCreated: (rule: SuppressionRuleItem & { suppressed_existing: number }) => void;
}

export function SuppressionModal({
  open,
  onClose,
  initialActor = "",
  initialSignature = "",
  initialReason = "",
  initialExpiresInDays = 30,
  draftNotice = null,
  onCreated,
}: SuppressionModalProps) {
  const [actorPattern, setActorPattern] = useState(initialActor);
  const [tokenSignature, setTokenSignature] = useState(initialSignature);
  const [reason, setReason] = useState(initialReason);
  const [expiresInDays, setExpiresInDays] = useState(initialExpiresInDays);
  const [applyToOpen, setApplyToOpen] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setActorPattern(initialActor);
      setTokenSignature(initialSignature);
      setReason(initialReason);
      setExpiresInDays(initialExpiresInDays);
      setApplyToOpen(true);
      setError(null);
    }
  }, [open, initialActor, initialSignature, initialReason, initialExpiresInDays]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (reason.trim().length < 3) {
      setError("Укажите причину подавления (минимум 3 символа).");
      return;
    }
    setSubmitting(true);
    try {
      const created = await api.createSuppression({
        actor_pattern: actorPattern.trim(),
        token_signature: tokenSignature.trim(),
        reason: reason.trim(),
        expires_in_days: expiresInDays,
        apply_to_open: applyToOpen,
      });
      onCreated(created);
      onClose();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Не удалось создать правило подавления.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <DialogModal
      open={open}
      title="Создать правило подавления (Suppression)"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose} disabled={submitting}>
            Отмена
          </button>
          <button
            type="submit"
            form="suppression-create-form"
            className="btn btn--primary"
            disabled={submitting || !actorPattern.trim() || !tokenSignature.trim()}
          >
            {submitting ? "Сохранение…" : "Создать правило"}
          </button>
        </>
      }
    >
      <form id="suppression-create-form" className="stack-md" onSubmit={handleSubmit}>
        {draftNotice && (
          <div className={`banner ${draftNotice.shouldSuppress ? "banner--info" : "banner--warning"}`}>
            <div>
              <div className="banner__title">
                {draftNotice.shouldSuppress
                  ? `Черновик LLM (${draftNotice.profile} · ${draftNotice.model}) — правило ещё не сохранено`
                  : `Внимание от LLM (${draftNotice.profile} · ${draftNotice.model}): подавление может быть рискованным`}
              </div>
              <div className="banner__text">{draftNotice.cautionNote}</div>
            </div>
          </div>
        )}

        <div className="banner banner--info">
          <div className="banner__text">
            Подходящие новые тревоги не удаляются, а получают статус <strong>«Подавлен правилом»</strong> с
            привязкой к этому правилу и видны во вкладке «Подавлено» (полный аудит). Поддерживаются подстановки{" "}
            <code>*</code> и <code>?</code>.
          </div>
        </div>

        {error && <ErrorBanner title="Не удалось сохранить" message={error} />}

        <label className="field">
          <span className="field__label">Шаблон субъекта (actor_pattern)</span>
          <input
            className="input mono"
            type="text"
            value={actorPattern}
            onChange={(e) => setActorPattern(e.target.value)}
            placeholder="например: role:trailsentinel-*"
            required
          />
        </label>

        <label className="field">
          <span className="field__label">Сигнатура тревоги (token_signature)</span>
          <input
            className="input mono"
            type="text"
            value={tokenSignature}
            onChange={(e) => setTokenSignature(e.target.value)}
            placeholder="например: lstm,markov|iam.amazonaws.com:*"
            required
          />
        </label>

        <label className="field">
          <span className="field__label">Причина подавления (обязательно для аудита)</span>
          <textarea
            className="textarea"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="Опишите, почему эта последовательность штатная и безопасна…"
            required
            minLength={3}
          />
        </label>

        <div className="grid-2">
          <label className="field">
            <span className="field__label">Срок действия</span>
            <select
              className="select"
              value={expiresInDays}
              onChange={(e) => setExpiresInDays(Number(e.target.value))}
            >
              <option value={7}>7 дней</option>
              <option value={14}>14 дней</option>
              <option value={30}>30 дней (рекомендуется)</option>
              <option value={90}>90 дней</option>
              <option value={180}>180 дней</option>
            </select>
          </label>
          <div className="field" style={{ justifyContent: "flex-end" }}>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={applyToOpen}
                onChange={(e) => setApplyToOpen(e.target.checked)}
              />
              <span>Подавить текущие открытые совпадения</span>
            </label>
          </div>
        </div>
      </form>
    </DialogModal>
  );
}
