import { createRoot } from "react-dom/client";
import { App } from "./App";
import "./styles.css";

// El menú del navegador ofrece guardar o imprimir la página.
window.addEventListener("contextmenu", (e) => e.preventDefault());

createRoot(document.getElementById("root")!).render(<App />);
