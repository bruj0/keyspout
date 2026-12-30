import { StrictMode, type ReactElement } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import { App } from "./App";
import { ProtectedKeyspoutApp } from "./ProtectedKeyspout";
import { ProtectedOperatorApp } from "./ProtectedOperator";

const root = document.getElementById("root");
if (root === null) throw new Error("no #root");
const role = root.dataset.role ?? "personal";
function roleApp(): ReactElement {
  if (role === "protected-keyspout") return <ProtectedKeyspoutApp />;
  if (role === "protected-operator") return <ProtectedOperatorApp />;
  return <App />;
}
createRoot(root).render(<StrictMode>{roleApp()}</StrictMode>);
