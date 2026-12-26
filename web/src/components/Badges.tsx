import {
  AlertOctagon,
  AlertTriangle,
  Ban,
  CheckCircle2,
  CircleDot,
  Clock,
  Eye,
  Info,
  PauseCircle,
  PlayCircle,
  ShieldCheck,
  StopCircle,
  XCircle,
} from "lucide-react";
import type { IncidentStatus, Priority, ReplayStatus, ThresholdTier } from "../api/types";
import { PRIORITY_LABELS, REPLAY_STATUS_LABELS, STATUS_LABELS, TIER_LABELS } from "../utils/format";

export function PriorityBadge({ priority }: { priority: Priority | null | undefined }) {
  if (!priority) {
    return (
      <span className="badge badge--ok">
        <ShieldCheck size={12} aria-hidden="true" />
        Норма
      </span>
    );
  }
  if (priority === "high") {
    return (
      <span className="badge badge--high">
        <AlertOctagon size={12} aria-hidden="true" />
        {PRIORITY_LABELS.high}
      </span>
    );
  }
  if (priority === "medium") {
    return (
      <span className="badge badge--medium">
        <AlertTriangle size={12} aria-hidden="true" />
        {PRIORITY_LABELS.medium}
      </span>
    );
  }
  return (
    <span className="badge badge--low">
      <Info size={12} aria-hidden="true" />
      {PRIORITY_LABELS.low}
    </span>
  );
}

export function StatusBadge({ status }: { status: IncidentStatus }) {
  const label = STATUS_LABELS[status] ?? status;
  switch (status) {
    case "open":
      return (
        <span className="badge badge--danger">
          <CircleDot size={12} aria-hidden="true" />
          {label}
        </span>
      );
    case "acknowledged":
      return (
        <span className="badge badge--warning">
          <Eye size={12} aria-hidden="true" />
          {label}
        </span>
      );
    case "resolved":
      return (
        <span className="badge badge--resolved">
          <CheckCircle2 size={12} aria-hidden="true" />
          {label}
        </span>
      );
    case "false_positive":
      return (
        <span className="badge">
          <XCircle size={12} aria-hidden="true" />
          {label}
        </span>
      );
    case "suppressed":
      return (
        <span className="badge badge--suppressed">
          <Ban size={12} aria-hidden="true" />
          {label}
        </span>
      );
  }
}

export function TierBadge({ tier }: { tier: ThresholdTier | null | undefined }) {
  if (!tier) return null;
  const cls =
    tier === "strict_005"
      ? "badge--high"
      : tier === "sensitive_01"
        ? "badge--medium"
        : tier === "rules_only"
          ? "badge--low"
          : "badge--ok";
  return <span className={`badge ${cls}`}>{TIER_LABELS[tier] ?? tier}</span>;
}

export function ReplayStatusBadge({ status }: { status: ReplayStatus }) {
  const label = REPLAY_STATUS_LABELS[status] ?? status;
  switch (status) {
    case "running":
      return (
        <span className="badge badge--accent">
          <PlayCircle size={12} aria-hidden="true" />
          {label}
        </span>
      );
    case "paused":
      return (
        <span className="badge badge--warning">
          <PauseCircle size={12} aria-hidden="true" />
          {label}
        </span>
      );
    case "completed":
      return (
        <span className="badge badge--ok">
          <CheckCircle2 size={12} aria-hidden="true" />
          {label}
        </span>
      );
    case "stopped":
      return (
        <span className="badge">
          <StopCircle size={12} aria-hidden="true" />
          {label}
        </span>
      );
    default:
      return (
        <span className="badge">
          <Clock size={12} aria-hidden="true" />
          {label}
        </span>
      );
  }
}
