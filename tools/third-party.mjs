// Reúne las licencias de todo lo que se distribuye dentro del ejecutable.
//   node tools/third-party.mjs          escribe THIRD-PARTY-LICENSES.txt
//   node tools/third-party.mjs --check  falla si está desactualizado
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const root = new URL("..", import.meta.url);
const read = (path) => readFileSync(path, "utf8").replace(/^\uFEFF/, "").replaceAll("\r\n", "\n").trim();
const extra = (name) => {
  const text = read(new URL(`tools/licenses/${name}`, root));
  if (text.length < 100) throw new Error(`tools/licenses/${name} está vacío`);
  return text;
};
const licenseFile = (name) => /^(licen[cs]e|copying|notice|unlicense)/i.test(name);

const meta = JSON.parse(execFileSync("cargo",
  ["metadata", "--locked", "--format-version", "1", "--filter-platform", "x86_64-pc-windows-msvc"],
  { cwd: root, encoding: "utf8", maxBuffer: 1 << 28 }));
const packages = new Map(meta.packages.map((p) => [p.id, p]));
const nodes = new Map(meta.resolve.nodes.map((n) => [n.id, n]));

// Solo dependencias normales: las de compilación y pruebas no se distribuyen.
const shipped = new Set();
const pending = [meta.packages.find((p) => p.name === "passgestor").id];
while (pending.length) {
  const id = pending.pop();
  if (shipped.has(id)) continue;
  shipped.add(id);
  for (const d of nodes.get(id).deps) if (d.dep_kinds.some((k) => k.kind === null)) pending.push(d.pkg);
}

const mpl = meta.packages.filter((p) => p.name === "cssparser").map((p) => read(join(dirname(p.manifest_path), "LICENSE")))[0];
// Crates publicados sin su archivo de licencia.
const missing = { selectors: mpl, "webview2-com": extra("webview2-com.txt"), "webview2-com-macros": extra("webview2-com.txt"), "webview2-com-sys": extra("webview2-com.txt") };

const items = [];
const add = (name, version, license, source, folder) => {
  const files = readdirSync(folder, { withFileTypes: true }).filter((f) => f.isFile() && licenseFile(f.name)).map((f) => f.name).sort();
  const texts = files.map((f) => read(join(folder, f)));
  if (!texts.length && missing[name]) texts.push(missing[name]);
  if (!texts.length || texts.every((t) => t.length < 100)) throw new Error(`${name} no incluye su licencia; añádela a tools/licenses`);
  items.push({ name, version, license, source, texts });
};
for (const id of shipped) {
  const p = packages.get(id);
  if (p.source) add(p.name, p.version, p.license ?? "ver texto", p.repository ?? "", dirname(p.manifest_path));
}
for (const name of ["react", "react-dom", "scheduler", "@tauri-apps/api"]) {
  const folder = new URL(`node_modules/${name}/`, root);
  if (!existsSync(folder)) throw new Error("ejecuta antes npm ci");
  const p = JSON.parse(readFileSync(new URL("package.json", folder), "utf8"));
  const path = decodeURIComponent(folder.pathname).replace(/^\/(?=[A-Za-z]:)/, "");
  add(name, p.version, p.license, typeof p.repository === "string" ? p.repository : (p.repository?.url ?? ""), path);
}
items.push({ name: "Microsoft WebView2 SDK (cargador)", version: "", license: "BSD-3-Clause", source: "https://www.nuget.org/packages/Microsoft.Web.WebView2", texts: [extra("webview2-sdk.txt")] });
items.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : a.version < b.version ? -1 : 1));

// Los textos idénticos se escriben una sola vez.
const texts = new Map();
for (const i of items) for (const t of i.texts) texts.set(t, [...(texts.get(t) ?? []), `${i.name} ${i.version}`.trim()]);
const line = "=".repeat(78);
const out = `PassGestor: licencias de terceros

El código de PassGestor usa licencia MIT (véase LICENSE). El programa incluye además
los componentes siguientes, cada uno con su propia licencia. Los componentes con
licencia MPL-2.0 se usan sin modificar; su código fuente está en la dirección indicada.
La biblioteca estándar de Rust se distribuye con licencia MIT o Apache-2.0.
Las listas de palabras tienen licencia CC BY 4.0 (véase WORDLIST-LICENSES.md).

Generado por tools/third-party.mjs. No editar a mano.

${line}
COMPONENTES
${line}

${items.map((i) => `${i.name} ${i.version}`.trim() + `\n    ${i.license}${i.source ? `\n    ${i.source}` : ""}`).join("\n")}

${[...texts].map(([t, who]) => `${line}\n${who.join(", ")}\n${line}\n\n${t}\n`).join("\n")}`;

const target = new URL("THIRD-PARTY-LICENSES.txt", root);
if (process.argv.includes("--check")) {
  if (!existsSync(target) || readFileSync(target, "utf8").replaceAll("\r\n", "\n") !== out) {
    console.error("THIRD-PARTY-LICENSES.txt está desactualizado: ejecuta node tools/third-party.mjs");
    process.exit(1);
  }
  console.log(`Licencias al día: ${items.length} componentes`);
} else {
  writeFileSync(target, out);
  console.log(`${items.length} componentes, ${texts.size} textos distintos`);
}
