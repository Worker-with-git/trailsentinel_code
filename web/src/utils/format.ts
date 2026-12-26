import type {
  ActorCriticality,
  ActorEntityType,
  ActorSensitivityMode,
  IncidentStatus,
  Priority,
  ReplayMixMode,
  ReplayStatus,
  ThresholdTier,
} from "../api/types";

export type TimeZoneMode = "utc" | "local";

const numFmt = new Intl.NumberFormat("ru-RU");

export function formatInt(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return "—";
  return numFmt.format(value);
}

export function formatScore(value: number | null | undefined, digits = 4): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return "—";
  return value.toFixed(digits);
}

export function formatPercent(rate: number | null | undefined, digits = 1): string {
  if (rate === null || rate === undefined || !Number.isFinite(rate)) return "—";
  return `${(rate * 100).toFixed(digits)} %`;
}

export function formatDateTime(iso: string | null | undefined, tz: TimeZoneMode = "utc"): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const fmt = new Intl.DateTimeFormat("ru-RU", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
    timeZone: tz === "utc" ? "UTC" : undefined,
  });
  return `${fmt.format(d)}${tz === "utc" ? " UTC" : ""}`;
}

export function formatTimeShort(iso: string | null | undefined, tz: TimeZoneMode = "utc"): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const fmt = new Intl.DateTimeFormat("ru-RU", {
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
    timeZone: tz === "utc" ? "UTC" : undefined,
  });
  return fmt.format(d);
}

export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) return "—";
  if (seconds < 1) return "< 1 с";
  const s = Math.round(seconds);
  if (s < 60) return `${s} с`;
  const m = Math.floor(s / 60);
  const remS = s % 60;
  if (m < 60) return remS > 0 ? `${m} м ${remS} с` : `${m} м`;
  const h = Math.floor(m / 60);
  const remM = m % 60;
  return remM > 0 ? `${h} ч ${remM} м` : `${h} ч`;
}

export function shortHash(hash: string | null | undefined, head = 12): string {
  if (!hash) return "—";
  if (hash.length <= head) return hash;
  return `${hash.slice(0, head)}…`;
}

export const PRIORITY_LABELS: Record<Priority, string> = {
  high: "Высокий",
  medium: "Средний",
  low: "Низкий",
};

export const STATUS_LABELS: Record<IncidentStatus, string> = {
  open: "Открыт",
  acknowledged: "В работе",
  resolved: "Подтверждён / закрыт",
  false_positive: "Ложное срабатывание",
  suppressed: "Подавлен правилом",
};

export const TIER_LABELS: Record<ThresholdTier, string> = {
  strict_005: "Строгий (0,5 %)",
  sensitive_01: "Чувствительный (1 %)",
  rules_only: "Правила (R1/R2)",
  normal: "Норма",
};

export const REPLAY_STATUS_LABELS: Record<ReplayStatus, string> = {
  pending: "Ожидает",
  running: "Выполняется",
  paused: "На паузе",
  completed: "Завершён",
  stopped: "Остановлен",
};

export const MIX_MODE_LABELS: Record<ReplayMixMode, { label: string; desc: string }> = {
  interleaved: {
    label: "Чередование (рекомендуется)",
    desc: "Спокойный старт на фоне own, затем равномерное вплетение атак и контрольных сценариев",
  },
  chronological: {
    label: "Хронологический",
    desc: "Сортировка всех сессий по исходному времени старта",
  },
  attacks_first: {
    label: "Сначала сценарии",
    desc: "Сначала синтетические сценарии, затем фоновые сессии own",
  },
};

export const FEATURE_GROUP_INFO: Record<string, { label: string; desc: string }> = {
  token: {
    label: "API-вызов (токен)",
    desc: "Необычное действие или порядок вызовов eventSource:eventName",
  },
  error: {
    label: "Класс ошибки",
    desc: "Аномальный профиль ошибок доступа / отказов",
  },
  read_only: {
    label: "Чтение / изменение",
    desc: "Неожиданное соотношение readOnly- и изменяющих вызовов",
  },
  via: {
    label: "Через службу (invokedBy)",
    desc: "Нетипичный запуск через AWS-сервис (Lambda и др.)",
  },
  region: {
    label: "Регион AWS",
    desc: "Нехарактерный регион выполнения (us-east-2 / us-east-1 / прочие)",
  },
  address: {
    label: "Тип IP-адреса",
    desc: "Категория источника (service / aws / external / internal)",
  },
  client: {
    label: "Клиент (userAgent)",
    desc: "Необычное семейство клиента (boto3, aws-cli, console, service)",
  },
  numeric: {
    label: "Временной ритм",
    desc: "Интервалы Δt между вызовами, час UTC и признак выходного дня",
  },
};

export const RULE_INFO: Record<"r1" | "r2" | "r3", { title: string; desc: string }> = {
  r1: {
    title: "R1 — Новые API-вызовы",
    desc: "В сессии встретились токены, которых не было в обучающей выборке",
  },
  r2: {
    title: "R2 — Всплеск отказов доступа",
    desc: "≥ 3 ошибок доступа (AccessDenied / Unauthorized) в окне",
  },
  r3: {
    title: "R3 — Чувствительные вызовы",
    desc: "Обращение к справочнику из 90 чувствительных API AWS (одиночное R3 инцидент не создаёт)",
  },
};

export const DATASET_LABELS: Record<string, string> = {
  own: "Свой аккаунт (own)",
  synthetic: "Синтетика (synthetic)",
  flaws: "Внешний (flaws.cloud)",
};

const ASSUMED_ROLE_RE = /^(arn:aws:sts::[^:]+:assumed-role\/[^/]+)\/.+$/;
const ASSUMED_ROLE_CANON_RE = /^arn:aws:sts::[^:]+:assumed-role\/([^/]+)$/;
const IAM_USER_RE = /^arn:aws:iam::[^:]+:user\/(.+)$/;
const IAM_ROOT_RE = /^arn:aws:iam::[^:]+:root$/;

export function canonicalPrincipal(actorKey: string): string {
  const cleaned = actorKey.trim();
  const match = ASSUMED_ROLE_RE.exec(cleaned);
  return match ? match[1] : cleaned;
}

export function defaultPrincipalLabel(actorKey: string): string {
  const canon = canonicalPrincipal(actorKey);
  const roleMatch = ASSUMED_ROLE_CANON_RE.exec(canon);
  if (roleMatch) return roleMatch[1];
  const userMatch = IAM_USER_RE.exec(canon);
  if (userMatch) return userMatch[1];
  if (IAM_ROOT_RE.test(canon)) return "root";
  if (canon.startsWith("service:")) return canon.slice("service:".length);
  return canon;
}

export const ACTOR_ENTITY_LABELS: Record<ActorEntityType, string> = {
  human: "Пользователь",
  admin: "Администратор",
  automation: "Автоматизация",
  service: "Сервис AWS",
  unknown: "Не задан",
};

export const ACTOR_CRITICALITY_LABELS: Record<ActorCriticality, string> = {
  critical: "Критичный",
  high: "Высокий",
  normal: "Обычный",
  low: "Низкий",
};

export const ACTOR_SENSITIVITY_LABELS: Record<ActorSensitivityMode, { label: string; desc: string }> = {
  inherit: {
    label: "По умолчанию",
    desc: "Стандартные пороги связки S4 (0,5 % и 1 %)",
  },
  strict_005: {
    label: "Строгий (0,5 %)",
    desc: "Снижение шума: одиночный 1 % (medium) не создаёт инцидент, только high и R1–R2",
  },
  sensitive_01: {
    label: "Чувствительный (1 %)",
    desc: "Усиленный контроль: одиночный 1 % поднимается в high для быстрого разбора",
  },
  custom: {
    label: "Свои пороги",
    desc: "Персональные пороги LSTM-AE / Маркова-1 для операционных инцидентов (сырые оценки сохраняются)",
  },
};
