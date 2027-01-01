import { type ComponentProps, type ReactNode, useCallback, useEffect, useId, useRef, useState } from "react";
import { api, message } from "./ipc";
import { charClass } from "./util";

const PATHS = {
  all: "M4 6h16M4 12h16M4 18h16",
  star: "M12 4l2.5 5.1 5.6.8-4 3.9.9 5.6-5-2.6-5 2.6.9-5.6-4-3.9 5.6-.8z",
  login: "M12 12a4 4 0 100-8 4 4 0 000 8zM4 20c1-4 4-6 8-6s7 2 8 6",
  api_key: "M8 7l-5 5 5 5M16 7l5 5-5 5M13.5 5l-3 14",
  secure_note: "M6 3h9l4 4v14H6zM15 3v4h4M9 12h7M9 16h7",
  dice: "M5 5h14v14H5zM9 9h.01M15 15h.01M15 9h.01M9 15h.01M12 12h.01",
  health: "M3 13h4l2-6 4 11 3-8 1.5 3H21",
  settings: "M4 7h9M17 7h3M4 17h3M11 17h9M15 4.5v5M9 14.5v5",
  info: "M12 21a9 9 0 100-18 9 9 0 000 18zM12 11v5M12 8h.01",
  lock: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 017 0v3",
  eye: "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12zM12 14.5a2.5 2.5 0 100-5 2.5 2.5 0 000 5z",
  hide: "M4 4l16 16M9.5 6c8-2 12 6 12 6s-1 2-3 3.8M6 8c-2.3 1.7-3.5 4-3.5 4s3.5 6.5 9.5 6.5c1.4 0 2.6-.3 3.7-.8",
  copy: "M9 9h11v11H9zM5 15H4V4h11v1",
  plus: "M12 5v14M5 12h14",
  close: "M6 6l12 12M18 6L6 18",
  hello: "M9 10h.01M15 10h.01M8.5 14.5c2 2.3 5 2.3 7 0M4 8V4h4M16 4h4v4M20 16v4h-4M8 20H4v-4",
  up: "M6 15l6-6 6 6",
  down: "M6 9l6 6 6-6",
  edit: "M4 20h4L19 9l-4-4L4 16z",
  mail: "M3 6h18v12H3zM3 7l9 7 9-7",
} as const;
export type IconName = keyof typeof PATHS;

export function Icon({ name }: { name: IconName }) {
  return (
    <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
      <path d={PATHS[name]} />
    </svg>
  );
}

/** Dial de caja fuerte: `value` (0–1) es lo que queda; sin él, gira mientras trabaja. */
export function Dial({ value, size = 22 }: { value?: number; size?: number }) {
  const ticks = size > 60 ? 40 : 12;
  const lit = value === undefined ? ticks : Math.ceil(value * ticks);
  return (
    <svg className={value === undefined ? "dial turning" : "dial"} width={size} height={size} viewBox="-50 -50 100 100" aria-hidden="true">
      {Array.from({ length: ticks }, (_, i) => (
        <line key={i} className={i < lit ? "lit" : ""} y1={size > 60 && i % 5 ? -42 : -36} y2="-47" strokeWidth={size > 60 ? 2 : 7} transform={`rotate(${(i * 360) / ticks})`} />
      ))}
    </svg>
  );
}

type FieldProps = { label: string; hint?: ReactNode } & ComponentProps<"input">;

/** Sin autocompletado ni corrector, que podría enviar el texto fuera. */
export function Input({ label, hint, ...props }: FieldProps) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input id={id} autoComplete="off" autoCorrect="off" autoCapitalize="off" spellCheck={false} {...props} />
      {hint && <p className="hint">{hint}</p>}
    </div>
  );
}

export function TextArea({ label, hint, ...props }: { label: string; hint?: ReactNode } & ComponentProps<"textarea">) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <textarea id={id} autoComplete="off" spellCheck={false} {...props} />
      {hint && <p className="hint">{hint}</p>}
    </div>
  );
}

export function Check({ label, ...props }: { label: ReactNode } & ComponentProps<"input">) {
  return (
    <label className="check">
      <input type="checkbox" {...props} />
      <span>{label}</span>
    </label>
  );
}

const LEVELS = ["Muy débil", "Débil", "Mejorable", "Buena", "Fuerte"];

/** Contraseña maestra nueva, con estimación de fortaleza. */
export function NewPassword({ name = "password", label = "Contraseña maestra" }: { name?: string; label?: string }) {
  const [score, setScore] = useState<number | null>(null);
  const timer = useRef(0);
  useEffect(() => () => clearTimeout(timer.current), []);
  const measure = (input: HTMLInputElement) => {
    clearTimeout(timer.current);
    timer.current = window.setTimeout(() => {
      if (!input.value) return setScore(null);
      void api.strength(input.value).then((s) => setScore(s.score));
    }, 150);
  };
  return (
    <>
      <Input
        label={label}
        name={name}
        type="password"
        required
        onInput={(e) => measure(e.currentTarget)}
        hint={score === null ? "Mínimo 12 caracteres. Nadie puede recuperarla por ti." : `Estimación: ${LEVELS[score]}`}
      />
      <meter className="strength" min={0} max={4} low={2} high={3} optimum={4} value={score ?? 0} aria-label="Fortaleza estimada" />
      <Input label="Repite la contraseña" name={`${name}2`} type="password" required />
    </>
  );
}

/** Lee un campo de contraseña y lo vacía en el acto. */
export function take(form: HTMLFormElement, name: string): string {
  const input = form.elements.namedItem(name) as HTMLInputElement;
  const { value } = input;
  input.value = "";
  return value;
}

/** Lee las dos copias de una contraseña nueva; lanza un texto si no coinciden. */
export function takeNew(form: HTMLFormElement, name = "password"): string {
  const first = take(form, name);
  if (first !== take(form, `${name}2`)) throw "Las contraseñas no coinciden. Escríbelas de nuevo.";
  return first;
}

/** Ejecuta una acción mostrando progreso y error en el lugar donde ocurre. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const run = useCallback(async (action: () => Promise<void>) => {
    setBusy(true);
    setError("");
    try {
      await action();
    } catch (e) {
      setError(typeof e === "string" ? e : message(e));
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, error, run, setError };
}

export function Problem({ text }: { text: string }) {
  return text ? <p className="problem" role="alert">{text}</p> : null;
}

/** Texto secreto con cifras y símbolos diferenciados por color. */
export function SecretText({ text }: { text: string }) {
  return (
    <code className="secret">
      {Array.from(text, (c, i) => <span key={i} className={charClass(c)}>{c}</span>)}
    </code>
  );
}

export function Dialog({ title, children, onClose }: { title: string; children: ReactNode; onClose?: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    d?.showModal();
    return () => d?.close();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-label={title}
      onCancel={(e) => {
        e.preventDefault();
        onClose?.();
      }}
    >
      <h2>{title}</h2>
      {children}
    </dialog>
  );
}

export function RecoveryKey({ value, onDone, copied }: { value: string; onDone: () => void; copied: (secs: number) => void }) {
  const [saved, setSaved] = useState(false);
  const { error, run } = useAction();
  return (
    <Dialog title="Guarda tu clave de recuperación">
      <p>Abre la bóveda si olvidas la contraseña. Escríbela en papel y guárdala lejos de este equipo. No se volverá a mostrar.</p>
      <p className="recovery"><code>{value}</code></p>
      <Check label="La he guardado en un lugar seguro" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
      <Problem text={error} />
      <div className="actions">
        <button type="button" onClick={() => run(async () => copied(await api.copyText(value)))}>Copiar</button>
        <button type="button" className="primary" disabled={!saved} onClick={onDone}>Continuar</button>
      </div>
    </Dialog>
  );
}
