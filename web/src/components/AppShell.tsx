import { useCallback, useEffect, useState } from "react";
import type { ReactNode } from "react";
import { NavLink, useLocation, useNavigate } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  Clock,
  FileSearch,
  Layers,
  LogOut,
  Monitor,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Play,
  RefreshCw,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Users,
} from "lucide-react";
import { api } from "../api/client";
import type { AutoRefreshInterval, HealthResponse } from "../api/types";
import { useAuth } from "../context/AuthContext";
import { usePreferences } from "../context/PreferencesContext";
import type { ThemePreference } from "../context/PreferencesContext";
import { useAutoRefresh } from "../hooks/useAutoRefresh";

const NAV_ITEMS = [
  { to: "/", label: "Обзор и модель", icon: Activity, end: true },
  { to: "/incidents", label: "Инциденты", icon: AlertTriangle, end: false },
  { to: "/actors", label: "Субъекты", icon: Users, end: false },
  { to: "/sessions", label: "Сессии", icon: Layers, end: false },
  { to: "/events", label: "События", icon: FileSearch, end: false },
  { to: "/replay", label: "Replay (демо)", icon: Play, end: false },
  { to: "/settings", label: "Настройки", icon: Settings, end: false },
];

const ROUTE_TITLES: Record<string, string> = {
  "/": "Обзор системы и статус модели",
  "/incidents": "Инциденты и воронка тревог",
  "/actors": "Профили субъектов (UEBA)",
  "/sessions": "Сессии CloudTrail",
  "/events": "Журнал событий CloudTrail",
  "/replay": "Replay — изолированная демонстрация",
  "/settings": "Настройки и оповещения",
};

const REFRESH_OPTIONS: Array<{ value: AutoRefreshInterval; label: string }> = [
  { value: 0, label: "Выкл" },
  { value: 15, label: "15с" },
  { value: 30, label: "30с" },
  { value: 60, label: "60с" },
];

export function AppShell({ children }: { children: ReactNode }) {
  const { session, logout } = useAuth();
  const {
    theme,
    resolvedTheme,
    setTheme,
    timeZone,
    setTimeZone,
    sidebarCollapsed,
    toggleSidebar,
    autoRefreshSeconds,
    setAutoRefreshSeconds,
  } = usePreferences();
  const location = useLocation();
  const navigate = useNavigate();
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [activeHighCount, setActiveHighCount] = useState<number>(0);

  const pollHealthAndCounts = useCallback(async () => {
    try {
      const res = await api.getHealth();
      setHealth(res);
    } catch {
      setHealth({ status: "degraded", db: "error", worker_ready: false });
    }
    if (session) {
      try {
        const nav = await api.getNavCounts();
        setActiveHighCount(nav.active_high ?? 0);
      } catch {
      }
    }
  }, [session]);

  useEffect(() => {
    void pollHealthAndCounts();
  }, [pollHealthAndCounts]);

  useAutoRefresh({
    intervalSeconds: autoRefreshSeconds > 0 ? autoRefreshSeconds : 30,
    paused: false,
    onTick: pollHealthAndCounts,
  });

  const currentTitle =
    location.pathname.startsWith("/sessions/")
      ? "Карточка сессии (рентген)"
      : ROUTE_TITLES[location.pathname] ?? "TrailSentinel";

  const themeTitle =
    theme === "system"
      ? `Системная тема (сейчас ${resolvedTheme === "dark" ? "тёмная" : "светлая"})`
      : theme === "dark"
        ? "Тёмная тема"
        : "Светлая тема";

  const cycleTheme = (next: ThemePreference) => setTheme(next);

  return (
    <div className={`shell ${sidebarCollapsed ? "is-sidebar-collapsed" : ""}`}>
      <aside
        id="app-sidebar"
        className="sidebar"
        aria-label="Основная навигация"
        aria-hidden={sidebarCollapsed || undefined}
        inert={sidebarCollapsed || undefined}
      >
        <div className="brand">
          <div className="brand__mark" aria-hidden="true">
            <Shield size={18} />
          </div>
          <div>
            <div className="brand__name">TrailSentinel</div>
            <div className="brand__tag">CloudTrail · LSTM-AE v1</div>
          </div>
        </div>

        <nav className="nav-group">
          <div className="nav-group__label">Мониторинг и разбор</div>
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) => `nav-link ${isActive ? "is-active" : ""}`}
            >
              <Icon size={16} aria-hidden="true" />
              <span style={{ flex: 1 }}>{label}</span>
              {to === "/incidents" && activeHighCount > 0 && (
                <span
                  className="badge badge--danger"
                  style={{ fontSize: "11px", paddingInline: "6px", minInlineSize: "20px", justifyContent: "center" }}
                  title={`Активных инцидентов высокого приоритета: ${activeHighCount}`}
                >
                  {activeHighCount}
                </span>
              )}
            </NavLink>
          ))}
        </nav>

        <div className="sidebar__footer">
          <div className="row row--between">
            <span>Пользователь</span>
            <strong style={{ color: "var(--text-primary)" }}>{session?.user.username ?? "—"}</strong>
          </div>
          <div className="row row--between">
            <span>Контур</span>
            <code>127.0.0.1</code>
          </div>
        </div>
      </aside>

      <div className="main-col">
        <header className="topbar">
          <div className="topbar__left">
            <button
              type="button"
              className="btn btn--ghost btn--icon"
              onClick={toggleSidebar}
              aria-expanded={!sidebarCollapsed}
              aria-controls="app-sidebar"
              aria-label={sidebarCollapsed ? "Открыть боковое меню" : "Скрыть боковое меню"}
              title={sidebarCollapsed ? "Открыть боковое меню" : "Скрыть боковое меню"}
            >
              {sidebarCollapsed ? (
                <PanelLeftOpen size={17} aria-hidden="true" />
              ) : (
                <PanelLeftClose size={17} aria-hidden="true" />
              )}
            </button>
            <span className="topbar__title">{currentTitle}</span>
            {health && (
              <button
                type="button"
                className={`badge ${health.worker_ready ? "badge--ok" : "badge--danger"}`}
                style={{ cursor: "pointer" }}
                onClick={() => navigate("/")}
                title="Перейти к статусу связки моделей и worker"
              >
                {health.worker_ready ? (
                  <>
                    <ShieldCheck size={12} aria-hidden="true" />
                    Модели готовы
                  </>
                ) : (
                  <>
                    <ShieldAlert size={12} aria-hidden="true" />
                    Деградация worker
                  </>
                )}
              </button>
            )}
          </div>

          <div className="topbar__right">
            <div
              className="segmented"
              role="group"
              aria-label="Интервал автообновления данных"
              title="Автообновление экранов (автоматически ставится на паузу в скрытой вкладке и при открытых формах)"
            >
              <span
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  paddingInline: "6px 2px",
                  color: autoRefreshSeconds > 0 ? "var(--accent)" : "var(--text-muted)",
                }}
                aria-hidden="true"
              >
                <RefreshCw size={12} />
              </span>
              {REFRESH_OPTIONS.map((opt) => (
                <button
                  key={opt.value}
                  type="button"
                  className={`segmented__btn ${autoRefreshSeconds === opt.value ? "is-active" : ""}`}
                  onClick={() => setAutoRefreshSeconds(opt.value)}
                >
                  {opt.label}
                </button>
              ))}
            </div>

            <div className="segmented" role="group" aria-label="Часовой пояс отображения">
              <button
                type="button"
                className={`segmented__btn ${timeZone === "utc" ? "is-active" : ""}`}
                onClick={() => setTimeZone("utc")}
                title="Отображать время в UTC (как в AWS CloudTrail)"
              >
                <Clock size={12} aria-hidden="true" />
                UTC
              </button>
              <button
                type="button"
                className={`segmented__btn ${timeZone === "local" ? "is-active" : ""}`}
                onClick={() => setTimeZone("local")}
                title="Отображать в локальном часовом поясе браузера"
              >
                Лок.
              </button>
            </div>

            <div className="segmented" role="group" aria-label="Тема оформления" title={themeTitle}>
              <button
                type="button"
                className={`segmented__btn ${theme === "system" ? "is-active" : ""}`}
                onClick={() => cycleTheme("system")}
                aria-label="Системная тема"
                title={`Системная (сейчас ${resolvedTheme === "dark" ? "тёмная" : "светлая"})`}
              >
                <Monitor size={13} aria-hidden="true" />
              </button>
              <button
                type="button"
                className={`segmented__btn ${theme === "light" ? "is-active" : ""}`}
                onClick={() => cycleTheme("light")}
                aria-label="Светлая тема"
                title="Светлая тема"
              >
                <Sun size={13} aria-hidden="true" />
              </button>
              <button
                type="button"
                className={`segmented__btn ${theme === "dark" ? "is-active" : ""}`}
                onClick={() => cycleTheme("dark")}
                aria-label="Тёмная тема"
                title="Тёмная тема"
              >
                <Moon size={13} aria-hidden="true" />
              </button>
            </div>

            <button
              type="button"
              className="btn btn--ghost btn--sm"
              onClick={() => void logout()}
              title="Завершить текущую серверную сессию"
            >
              <LogOut size={14} aria-hidden="true" />
              Выйти
            </button>
          </div>
        </header>

        <main className="page">{children}</main>
      </div>
    </div>
  );
}
