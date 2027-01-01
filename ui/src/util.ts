import type { Environment } from "./ipc";

const DAY = 86_400;

export const splitList = (text: string): string[] =>
  text.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);

/** Una credencial sigue siendo válida durante todo su último día, en hora local. */
export function dateToExpiry(value: string): number | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (!m) return null;
  return Math.floor(new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 23, 59, 59).getTime() / 1000);
}

export function expiryToDate(secs: number | null): string {
  if (secs === null) return "";
  const d = new Date(secs * 1000);
  const two = (n: number) => String(n).padStart(2, "0");
  return `${String(d.getFullYear()).padStart(4, "0")}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
}

export const formatDate = (secs: number): string =>
  secs === 0 ? "Fecha desconocida" : new Date(secs * 1000).toLocaleDateString("es", { dateStyle: "medium" });

export const formatDateTime = (ms: number): string =>
  new Date(ms).toLocaleString("es", { dateStyle: "medium", timeStyle: "short" });

export type Expiry = { state: "expired" | "soon" | "ok"; text: string };

/** Mismos umbrales que `health.rs`: caducada, o a menos de 30 días. */
export function expiry(at: number, now: number): Expiry {
  if (at <= now) return { state: "expired", text: `Caducó el ${formatDate(at)}` };
  const left = at - now;
  const days = Math.floor(left / DAY);
  if (left < 30 * DAY) {
    return { state: "soon", text: days === 0 ? "Caduca en menos de un día" : `Caduca en ${days} ${days === 1 ? "día" : "días"}` };
  }
  return { state: "ok", text: `Caduca el ${formatDate(at)}` };
}

export const environmentName = (e: Environment): string => (typeof e === "string" ? e : e.custom);

/** Clase de carácter, para distinguir a simple vista `0`/`O` o `1`/`l`. */
export const charClass = (c: string): "digit" | "symbol" | "letter" =>
  /\d/.test(c) ? "digit" : /\p{L}/u.test(c) ? "letter" : "symbol";

export const nowSecs = (): number => Math.floor(Date.now() / 1000);

/** Mueve un elemento una posición; devuelve `null` si ya está en el extremo. */
export function move<T>(list: T[], from: number, step: -1 | 1): T[] | null {
  const to = from + step;
  if (from < 0 || from >= list.length || to < 0 || to >= list.length) return null;
  const next = [...list];
  [next[from], next[to]] = [next[to]!, next[from]!];
  return next;
}
