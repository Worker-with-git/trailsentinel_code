import { useState } from "react";
import { Lock, Shield } from "lucide-react";
import { ApiError } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { ErrorBanner } from "../components/StateBlocks";

export function LoginPage() {
  const { login } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await login(username.trim(), password);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Не удалось выполнить вход.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="login-page">
      <div className="login-card">
        <div className="row" style={{ gap: "12px" }}>
          <div className="brand__mark" style={{ inlineSize: "38px", blockSize: "38px" }} aria-hidden="true">
            <Shield size={22} />
          </div>
          <div>
            <h1 style={{ fontSize: "var(--text-xl)", fontWeight: 700, letterSpacing: "-0.02em" }}>
              TrailSentinel
            </h1>
            <p style={{ fontSize: "var(--text-xs)", color: "var(--text-muted)" }}>
              Обнаружение аномалий AWS CloudTrail · Локальный контур
            </p>
          </div>
        </div>

        {error && <ErrorBanner title="Ошибка входа" message={error} />}

        <form className="stack-md" onSubmit={handleSubmit}>
          <label className="field">
            <span className="field__label">Имя пользователя</span>
            <input
              className="input"
              type="text"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="analyst"
              required
              autoFocus
            />
          </label>

          <label className="field">
            <span className="field__label">Пароль</span>
            <input
              className="input"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </label>

          <button
            type="submit"
            className="btn btn--primary"
            style={{ minBlockSize: "38px", marginBlockStart: "4px" }}
            disabled={submitting || !username.trim() || !password}
          >
            <Lock size={15} aria-hidden="true" />
            {submitting ? "Проверка учётных данных…" : "Войти"}
          </button>
        </form>

        <div className="banner" style={{ padding: "10px 12px" }}>
          <div className="banner__text">
            Паролей по умолчанию нет. Учётная запись создаётся локальной командой:{" "}
            <code>python -m trailsentinel app create-user --username analyst</code>
          </div>
        </div>
      </div>
    </div>
  );
}
