import { listen } from "@tauri-apps/api/event";
import { useCallback, useEffect, useState } from "react";
import { api, type Status } from "./ipc";
import { LockScreen } from "./LockScreen";
import { Dial } from "./ui";
import { Vault } from "./Vault";

const TOUCH_MS = 5000;

export interface Toast { text: string; seconds?: number; key: number }

export function App() {
  const [status, setStatus] = useState<Status | null>(null);
  const [older, setOlder] = useState(false);
  const [warning, setWarning] = useState(false);
  const [toast, setToast] = useState<Toast | null>(null);

  const refresh = useCallback(async () => {
    const s = await api.status();
    document.documentElement.dataset.theme = s.theme;
    setStatus(s);
  }, []);
  const notify = useCallback((text: string, seconds?: number) => setToast({ text, seconds, key: Date.now() }), []);
  const copied = useCallback((seconds: number) => notify("Copiado. El portapapeles se borra solo.", seconds), [notify]);

  useEffect(() => {
    void refresh();
    const stops = [
      // Rust recarga la página justo después; esto vacía la pantalla al instante.
      listen("session-locked", () => setStatus(null)),
      listen("lock-warning", () => setWarning(true)),
      listen("clipboard-cleared", () => notify("Portapapeles borrado.")),
    ];
    return () => stops.forEach((s) => void s.then((stop) => stop()));
  }, [refresh, notify]);

  // Solo cuenta la actividad real, y como mucho una vez cada 5 s.
  useEffect(() => {
    if (!status?.open) return;
    let last = 0;
    const touch = (e: Event) => {
      if (!e.isTrusted || (!warning && Date.now() - last < TOUCH_MS)) return;
      last = Date.now();
      setWarning(false);
      void api.touch();
    };
    const events = ["pointerdown", "pointermove", "keydown", "wheel"];
    events.forEach((n) => window.addEventListener(n, touch, { passive: true }));
    return () => events.forEach((n) => window.removeEventListener(n, touch));
  }, [status?.open, warning]);

  if (!status) return <main className="blank"><Dial size={72} /></main>;
  return (
    <>
      {status.open ? (
        <Vault status={status} refresh={refresh} notify={notify} copied={copied} older={older} />
      ) : (
        <LockScreen status={status} copied={copied} onOpen={(isOlder) => { setOlder(isOlder); void refresh(); }} />
      )}
      {warning && <div className="toast warning" role="alert">La bóveda está a punto de bloquearse por inactividad. Mueve el ratón para seguir.</div>}
      {!warning && toast && <ToastView key={toast.key} toast={toast} onEnd={() => setToast(null)} />}
    </>
  );
}

function ToastView({ toast, onEnd }: { toast: Toast; onEnd: () => void }) {
  const total = toast.seconds ?? 4;
  const [left, setLeft] = useState(total);
  useEffect(() => {
    const start = Date.now();
    const timer = setInterval(() => {
      const rest = total - (Date.now() - start) / 1000;
      if (rest <= 0) onEnd();
      else setLeft(rest);
    }, 250);
    return () => clearInterval(timer);
    // El temporizador pertenece a este aviso; cada aviso nuevo monta otro.
  }, [total]);
  return (
    <div className="toast" role="status">
      {toast.seconds && <Dial value={left / total} />}
      <span>{toast.text}</span>
      {toast.seconds && <span className="count">{Math.ceil(left)} s</span>}
    </div>
  );
}
