import { useEffect, useRef } from "react";

export interface UseAutoRefreshOptions {
  intervalSeconds: number;
  paused?: boolean;
  onTick: () => void | Promise<void>;
}

export function useAutoRefresh({ intervalSeconds, paused = false, onTick }: UseAutoRefreshOptions): void {
  const onTickRef = useRef(onTick);
  onTickRef.current = onTick;

  const runningRef = useRef(false);
  const lastRunRef = useRef<number>(Date.now());

  useEffect(() => {
    if (intervalSeconds <= 0 || paused) return;
    const ms = intervalSeconds * 1000;

    const trigger = async () => {
      if (typeof document !== "undefined" && document.hidden) return;
      if (runningRef.current) return;
      runningRef.current = true;
      lastRunRef.current = Date.now();
      try {
        await onTickRef.current();
      } finally {
        runningRef.current = false;
      }
    };

    const timer = window.setInterval(() => {
      void trigger();
    }, ms);

    const onVisibility = () => {
      if (!document.hidden && Date.now() - lastRunRef.current >= ms) {
        void trigger();
      }
    };
    document.addEventListener("visibilitychange", onVisibility);

    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [intervalSeconds, paused]);
}
