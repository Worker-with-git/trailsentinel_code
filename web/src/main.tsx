import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles/tokens.css";
import "./styles/base.css";
import "./styles/components.css";
import "./styles/layout.css";
import { App } from "./App";

const rootEl = document.getElementById("root");
if (!rootEl) {
  throw new Error("Корневой элемент #root не найден");
}

createRoot(rootEl).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
