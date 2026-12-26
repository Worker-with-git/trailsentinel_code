import { useState } from "react";
import type { ReactNode } from "react";
import { AlertCircle, Check, Copy, Inbox } from "lucide-react";
import { shortHash } from "../utils/format";

export function LoadingBlock({ text = "Загрузка данных…" }: { text?: string }) {
  return (
    <div className="empty-state" role="status" aria-live="polite">
      <span className="spinner" aria-hidden="true" />
      <span className="empty-state__desc">{text}</span>
    </div>
  );
}

export function ErrorBanner({
  title = "Ошибка загрузки",
  message,
  onRetry,
}: {
  title?: string;
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div className="banner banner--danger" role="alert">
      <AlertCircle size={18} className="banner__icon" aria-hidden="true" />
      <div style={{ flex: 1 }}>
        <div className="banner__title">{title}</div>
        <div className="banner__text">{message}</div>
      </div>
      {onRetry && (
        <button type="button" className="btn btn--sm" onClick={onRetry}>
          Повторить
        </button>
      )}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
  icon,
}: {
  title: string;
  description?: string;
  action?: ReactNode;
  icon?: ReactNode;
}) {
  return (
    <div className="empty-state">
      <div style={{ color: "var(--text-muted)" }} aria-hidden="true">
        {icon ?? <Inbox size={28} />}
      </div>
      <div className="empty-state__title">{title}</div>
      {description && <div className="empty-state__desc">{description}</div>}
      {action && <div style={{ marginBlockStart: "8px" }}>{action}</div>}
    </div>
  );
}

export function CopyText({
  value,
  display,
  truncateHead,
  className = "",
}: {
  value: string | null | undefined;
  display?: string;
  truncateHead?: number;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);

  if (!value) {
    return <span style={{ color: "var(--text-muted)" }}>—</span>;
  }

  const label = display ?? (truncateHead ? shortHash(value, truncateHead) : value);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    } catch {
    }
  };

  return (
    <span className={`row ${className}`} style={{ gap: "4px", display: "inline-flex" }}>
      <code title={value} style={{ fontSize: "var(--text-xs)" }}>
        {label}
      </code>
      <button
        type="button"
        className="btn btn--ghost btn--sm"
        style={{ minBlockSize: "22px", paddingInline: "4px" }}
        onClick={handleCopy}
        title="Скопировать полное значение"
        aria-label={`Скопировать ${label}`}
      >
        {copied ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
      </button>
    </span>
  );
}
