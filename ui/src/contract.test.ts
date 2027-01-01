// Comprueba en el código fuente lo que el tipado no puede garantizar.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { COLORS, ERRORS, message } from "./ipc";
import { charClass, dateToExpiry, expiry, expiryToDate, move, splitList } from "./util";

const root = join(import.meta.dirname, "..", "..");
const read = (p: string) => readFileSync(join(root, p), "utf8");
const sources = readdirSync(import.meta.dirname).filter((f) => /\.(tsx?|css)$/.test(f) && !f.includes(".test."));

describe("seguridad de la interfaz", () => {
  it.each(sources)("%s no persiste datos, no usa la red ni inserta HTML", (file) => {
    const text = read(`ui/src/${file}`);
    for (const banned of [/localStorage/, /sessionStorage/, /indexedDB/i, /document\.cookie/, /\bfetch\(/, /XMLHttpRequest/, /WebSocket/, /sendBeacon/, /dangerouslySetInnerHTML/, /innerHTML/, /\beval\(/, /console\./, /navigator\.clipboard/, /href=/, /url\(/, /@import/]) {
      expect(text).not.toMatch(banned);
    }
  });
  it("solo ipc.ts invoca comandos", () => {
    for (const f of sources.filter((f) => f !== "ipc.ts")) expect(read(`ui/src/${f}`)).not.toMatch(/\binvoke\b/);
  });
});

describe("contrato con Rust", () => {
  const names = (text: string, re: RegExp) => [...text.matchAll(re)].map((m) => m[1]!).sort();
  it("cada comando existe en los dos lados", () => {
    const rust = names(read("src-tauri/src/command_list.rs"), /^ {4}"(\w+)",$/gm);
    expect(names(read("ui/src/ipc.ts"), /invoke<.+?>\("(\w+)"/g)).toEqual(rust);
    expect(rust.length).toBeGreaterThan(30);
  });
  it("cada código de error tiene un mensaje", () => {
    const dto = read("src-tauri/src/dto.rs");
    const start = dto.indexOf("impl Failure");
    const block = dto.slice(start, dto.indexOf("let detail =", start));
    const codes = new Set([...names(block, /=> (?:\{\s*)?"(\w+)"/g), ...names(block, /code: "(\w+)"/g)]);
    expect(Object.keys(ERRORS).sort()).toEqual([...codes].sort());
  });
  it("los colores de grupo coinciden y todos tienen estilo", () => {
    const model = read("crates/vault-core/src/model.rs");
    const body = model.slice(model.indexOf("pub enum GroupColor {")).split("}")[0]!;
    expect([...body.matchAll(/^ {4}([A-Z]\w+),$/gm)].map((m) => m[1]!.toLowerCase())).toEqual([...COLORS]);
    for (const c of COLORS) expect(read("ui/src/styles.css")).toContain(`.dot.${c} {`);
  });
  it("los filtros que envía la interfaz existen en Rust", () => {
    const rust = read("crates/vault-core/src/search.rs").split("pub struct Filter {")[1]!.split("\n}")[0]!;
    const ui = read("ui/src/ipc.ts").split("export interface Filter {")[1]!.split("}")[0]!;
    expect(names(ui, /^ {2}(\w+)\?:/gm)).toEqual(names(rust, /pub (\w+):/g));
  });
  it("explica los errores sin exponer detalles internos", () => {
    expect(message({ code: "invalid_input", detail: "url" })).toBe("Hay un dato no válido: url.");
    expect(message(new Error("C:\\secreto"))).toBe("Ha ocurrido un error inesperado.");
  });
});

describe("atribución CC BY 4.0", () => {
  it("«Acerca de» cita autoría, licencia y modificaciones de ambas listas", () => {
    const about = read("ui/src/About.tsx");
    for (const t of ["victordargallo", "Electronic Frontier Foundation", "creativecommons.org/licenses/by/4.0/", "416", "8192", "7776", "7772"]) expect(about).toContain(t);
    expect(about.match(/La lista ha sido modificada/g)).toHaveLength(2);
  });
});

describe("utilidades", () => {
  it("la caducidad cubre el día completo y se puede volver a editar", () => {
    for (const d of ["2027-01-31", "2028-02-29", "9999-12-30"]) expect(expiryToDate(dateToExpiry(d))).toBe(d);
    expect(new Date(dateToExpiry("2027-06-15")! * 1000).getHours()).toBe(23);
    expect(dateToExpiry("")).toBeNull();
    expect(expiryToDate(null)).toBe("");
  });
  it("usa los mismos umbrales que Rust", () => {
    const day = 86_400, now = 1000 * day;
    expect(expiry(now, now).state).toBe("expired");
    expect(expiry(now + 1, now).state).toBe("soon");
    expect(expiry(now + 30 * day - 1, now).state).toBe("soon");
    expect(expiry(now + 30 * day, now).state).toBe("ok");
    expect(expiry(now + day, now).text).toBe("Caduca en 1 día");
  });
  it("reordena una posición y respeta los extremos", () => {
    expect(move(["a", "b", "c"], 1, -1)).toEqual(["b", "a", "c"]);
    expect(move(["a", "b", "c"], 1, 1)).toEqual(["a", "c", "b"]);
    for (const [from, step] of [[0, -1], [2, 1], [-1, 1], [5, -1]] as const) expect(move(["a", "b", "c"], from, step)).toBeNull();
  });
  it("separa listas y clasifica caracteres", () => {
    expect(splitList(" a, b\n\nc ,")).toEqual(["a", "b", "c"]);
    expect(["ñ", "0", "$"].map(charClass)).toEqual(["letter", "digit", "symbol"]);
  });
});
