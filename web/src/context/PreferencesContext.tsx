import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import type { AutoRefreshInterval } from "../api/types";
import type { TimeZoneMode } from "../utils/format";

export type ThemePreference = "system" | "light" | "dark";

const THEME_STORAGE_KEY = "ts-color-scheme";
const TZ_STORAGE_KEY = "ts-timezone";
const SIDEBAR_STORAGE_KEY = "ts-sidebar-collapsed";
const REFRESH_STORAGE_KEY = "ts-auto-refresh-s";

interface PreferencesContextValue {
  theme: ThemePreference;
  resolvedTheme: "light" | "dark";
  setTheme: (next: ThemePreference) => void;
  timeZone: TimeZoneMode;
  setTimeZone: (next: TimeZoneMode) => void;
  sidebarCollapsed: boolean;
  setSidebarCollapsed: (next: boolean) => void;
  toggleSidebar: () => void;
  autoRefreshSeconds: AutoRefreshInterval;
  setAutoRefreshSeconds: (next: AutoRefreshInterval) => void;
}

const PreferencesContext = createContext<PreferencesContextValue | null>(null);

function readStoredTheme(): ThemePreference {
  try {
    const val = localStorage.getItem(THEME_STORAGE_KEY);
    if (val === "light" || val === "dark") return val;
  } catch {
  }
  return "system";
}

function readStoredTz(): TimeZoneMode {
  try {
    const val = localStorage.getItem(TZ_STORAGE_KEY);
    if (val === "local" || val === "utc") return val;
  } catch {
  }
  return "utc";
}

function readStoredSidebarCollapsed(): boolean {
  try {
    return localStorage.getItem(SIDEBAR_STORAGE_KEY) === "true";
  } catch {
    return false;
  }
}

function readStoredAutoRefresh(): AutoRefreshInterval {
  try {
    const raw = Number(localStorage.getItem(REFRESH_STORAGE_KEY));
    if (raw === 0 || raw === 15 || raw === 30 || raw === 60) {
      return raw;
    }
  } catch {
  }
  return 30;
}

function getSystemScheme(): "light" | "dark" {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return "light";
  }
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function applyColorSchemeMeta(pref: ThemePreference): void {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  const content = pref === "system" ? "light dark" : pref;
  if (meta) {
    meta.content = content;
  } else {
    const created = document.createElement("meta");
    created.name = "color-scheme";
    created.content = content;
    document.head.appendChild(created);
  }
}

export function PreferencesProvider({ children }: { children: ReactNode }) {
  const [theme, setThemeState] = useState<ThemePreference>(() => readStoredTheme());
  const [systemScheme, setSystemScheme] = useState<"light" | "dark">(() => getSystemScheme());
  const [timeZone, setTimeZoneState] = useState<TimeZoneMode>(() => readStoredTz());
  const [sidebarCollapsed, setSidebarCollapsedState] = useState<boolean>(() =>
    readStoredSidebarCollapsed(),
  );
  const [autoRefreshSeconds, setAutoRefreshSecondsState] = useState<AutoRefreshInterval>(() =>
    readStoredAutoRefresh(),
  );

  useEffect(() => {
    applyColorSchemeMeta(theme);
  }, [theme]);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = (ev: MediaQueryListEvent) => {
      setSystemScheme(ev.matches ? "dark" : "light");
    };
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);

  useEffect(() => {
    const onStorage = (ev: StorageEvent) => {
      if (ev.key === THEME_STORAGE_KEY) {
        setThemeState(readStoredTheme());
      } else if (ev.key === TZ_STORAGE_KEY) {
        setTimeZoneState(readStoredTz());
      } else if (ev.key === SIDEBAR_STORAGE_KEY) {
        setSidebarCollapsedState(readStoredSidebarCollapsed());
      } else if (ev.key === REFRESH_STORAGE_KEY) {
        setAutoRefreshSecondsState(readStoredAutoRefresh());
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const setTheme = useCallback((next: ThemePreference) => {
    setThemeState(next);
    applyColorSchemeMeta(next);
    try {
      if (next === "system") {
        localStorage.removeItem(THEME_STORAGE_KEY);
      } else {
        localStorage.setItem(THEME_STORAGE_KEY, next);
      }
    } catch {
    }
  }, []);

  const setTimeZone = useCallback((next: TimeZoneMode) => {
    setTimeZoneState(next);
    try {
      localStorage.setItem(TZ_STORAGE_KEY, next);
    } catch {
    }
  }, []);

  const setSidebarCollapsed = useCallback((next: boolean) => {
    setSidebarCollapsedState(next);
    try {
      localStorage.setItem(SIDEBAR_STORAGE_KEY, next ? "true" : "false");
    } catch {
    }
  }, []);

  const toggleSidebar = useCallback(() => {
    setSidebarCollapsedState((prev) => {
      const next = !prev;
      try {
        localStorage.setItem(SIDEBAR_STORAGE_KEY, next ? "true" : "false");
      } catch {
      }
      return next;
    });
  }, []);

  const setAutoRefreshSeconds = useCallback((next: AutoRefreshInterval) => {
    setAutoRefreshSecondsState(next);
    try {
      localStorage.setItem(REFRESH_STORAGE_KEY, String(next));
    } catch {
    }
  }, []);

  const resolvedTheme = theme === "system" ? systemScheme : theme;

  const value = useMemo<PreferencesContextValue>(
    () => ({
      theme,
      resolvedTheme,
      setTheme,
      timeZone,
      setTimeZone,
      sidebarCollapsed,
      setSidebarCollapsed,
      toggleSidebar,
      autoRefreshSeconds,
      setAutoRefreshSeconds,
    }),
    [
      theme,
      resolvedTheme,
      setTheme,
      timeZone,
      setTimeZone,
      sidebarCollapsed,
      setSidebarCollapsed,
      toggleSidebar,
      autoRefreshSeconds,
      setAutoRefreshSeconds,
    ],
  );

  return <PreferencesContext.Provider value={value}>{children}</PreferencesContext.Provider>;
}

export function usePreferences(): PreferencesContextValue {
  const ctx = useContext(PreferencesContext);
  if (!ctx) {
    throw new Error("usePreferences must be used within PreferencesProvider");
  }
  return ctx;
}
