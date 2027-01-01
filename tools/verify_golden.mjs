// Verificacion independiente del formato .vault. Sigue docs/FASE-1-ESPECIFICACION.md con
// OpenSSL (Node 24.7 o posterior) y un HChaCha20 escrito aqui; no usa nada del codigo Rust.
//
//   node tools/verify_golden.mjs                   comprueba los archivos de referencia
//   node tools/verify_golden.mjs mi-boveda.vault   pide la contrasena y comprueba tu boveda
//
// Solo lee el archivo. De una boveda propia muestra recuentos, nunca su contenido.
import { argon2Sync, createDecipheriv, createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { stdin, stderr } from "node:process";
import { createInterface } from "node:readline";
import { Writable } from "node:stream";

const dir = new URL("../crates/vault-core/tests/data/", import.meta.url);
const load = (name) => readFileSync(new URL(name, dir));
const password = Buffer.from("contraseña-de-referencia-nº1".normalize("NFC"));
const recoveryText = readFileSync(new URL("golden_v1.recovery.txt", dir), "utf8").replaceAll("-", "").trim();

function hchacha20(key, nonce16) {
  const s = new Uint32Array(16);
  s.set([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
  for (let i = 0; i < 8; i++) s[4 + i] = key.readUInt32LE(i * 4);
  for (let i = 0; i < 4; i++) s[12 + i] = nonce16.readUInt32LE(i * 4);
  const rot = (x, n) => (x << n) | (x >>> (32 - n));
  const qr = (a, b, c, d) => {
    s[a] += s[b]; s[d] = rot(s[d] ^ s[a], 16);
    s[c] += s[d]; s[b] = rot(s[b] ^ s[c], 12);
    s[a] += s[b]; s[d] = rot(s[d] ^ s[a], 8);
    s[c] += s[d]; s[b] = rot(s[b] ^ s[c], 7);
  };
  for (let i = 0; i < 10; i++) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
  const out = Buffer.alloc(32);
  [0, 1, 2, 3, 12, 13, 14, 15].forEach((w, i) => out.writeUInt32LE(s[w], i * 4));
  return out;
}

function xopen(key, nonce, aad, ciphertext, tag) {
  const d = createDecipheriv("chacha20-poly1305", hchacha20(key, nonce.subarray(0, 16)),
    Buffer.concat([Buffer.alloc(4), nonce.subarray(16)]), { authTagLength: 16 });
  d.setAAD(aad, { plaintextLength: ciphertext.length });
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ciphertext), d.final()]);
}

const ctx = (label) => Buffer.concat([Buffer.from(label)], 24);

function open(file, offset, secret) {
  const slot = file.subarray(offset, offset + 128);
  const kek = argon2Sync("argon2id", {
    message: secret, nonce: slot.subarray(16, 48), tagLength: 32,
    memory: slot.readUInt32LE(4), passes: slot.readUInt32LE(8), parallelism: slot.readUInt32LE(12),
  });
  const aad = Buffer.concat([ctx("PassGestor/v1/dek-wrap"), file.subarray(0, 32), slot.subarray(0, 72)]);
  const dek = xopen(kek, slot.subarray(48, 72), aad, slot.subarray(72, 104), slot.subarray(104, 120));
  const plain = xopen(dek, file.subarray(288, 312),
    Buffer.concat([ctx("PassGestor/v1/payload"), file.subarray(0, 320)]),
    file.subarray(320, -16), file.subarray(-16));
  const length = Number(plain.readBigUInt64LE(0));
  return JSON.parse(plain.subarray(8, 8 + length).toString("utf8"));
}

/** Lee una linea sin mostrarla en pantalla. */
function askPassword() {
  stderr.write("Contraseña maestra: ");
  const silent = new Writable({ write: (_chunk, _encoding, done) => done() });
  const input = createInterface({ input: stdin, output: silent, terminal: stdin.isTTY });
  return new Promise((resolve) => input.once("line", (line) => { input.close(); stderr.write("\n"); resolve(line); }));
}

if (process.argv[2]) {
  const file = readFileSync(process.argv[2]);
  const magic = Buffer.from([0x89, 0x50, 0x47, 0x56, 0x0d, 0x0a, 0x1a, 0x0a]);
  if (file.length < 65872 || !file.subarray(0, 8).equals(magic) || file.readUInt16LE(8) !== 1) {
    console.error("No es una bóveda .vault de formato 1");
    process.exit(1);
  }
  console.log(`Argon2id: ${file.readUInt32LE(36) / 1024} MiB, ${file.readUInt32LE(40)} pasadas, ${file.readUInt32LE(44)} carriles`);
  console.log(`Clave de recuperación: ${file[160] === 2 ? "sí" : "no"}`);
  let payload;
  try {
    payload = open(file, 32, Buffer.from((await askPassword()).normalize("NFC")));
  } catch {
    console.error("No se pudo abrir: contraseña incorrecta o archivo modificado");
    process.exit(1);
  }
  const count = {};
  for (const e of payload.entries) { const kind = Object.keys(e.data ?? { login: 0 })[0]; count[kind] = (count[kind] ?? 0) + 1; }
  console.log(`OK: cabecera y contenido auténticos. Esquema ${payload.schema}, revisión ${payload.revision}`);
  console.log(`Entradas: ${payload.entries.length}`, count);
  if (payload.groups) {
    const ids = new Set(payload.groups.map((g) => g.id));
    const links = payload.entries.flatMap((e) => e.groups);
    console.log(`Grupos: ${ids.size}, con ${links.length} asignaciones${links.every((g) => ids.has(g)) ? "" : " (alguna apunta a un grupo inexistente)"}`);
  }
  process.exit(0);
}

// Base32 Crockford: 32 simbolos de clave y 4 de control.
const bits = [...recoveryText].map((c) => "0123456789ABCDEFGHJKMNPQRSTVWXYZ".indexOf(c).toString(2).padStart(5, "0")).join("");
const recovery = Buffer.from(bits.slice(0, 160).match(/.{8}/g).map((b) => parseInt(b, 2)));
const digest = createHash("sha256").update("PassGestor/v1/recovery-check").update(recovery).digest();
const control = [...digest.subarray(0, 3)].map((b) => b.toString(2).padStart(8, "0")).join("").slice(0, 20);
if (control !== bits.slice(160)) throw new Error("control de la clave de recuperacion incorrecto");

const check = (ok, what) => { if (!ok) throw new Error(what); };
const v1 = load("golden_v1.vault");
for (const [name, payload] of [["contrasena", open(v1, 32, password)], ["recuperacion", open(v1, 160, recovery)]]) {
  const e = payload.entries[0];
  check(payload.schema === 1 && e.title === "Correo" && e.password === 'p"ñ\\1', name);
  console.log(`OK golden_v1.vault (${name}): esquema 1, ${payload.entries.length} entrada`);
}
const v2 = open(load("golden_v1_schema2.vault"), 32, password);
const [login, key, note] = v2.entries.map((e) => e.data);
check(v2.schema === 2 && login.login.password === 'p"ñ\\1', "inicio de sesion");
check(key.api_key.secret === "clave-de-ejemplo" && key.api_key.environment === "prod", "clave de API");
check(note.secure_note.content === "linea 1\nlinea 2\n", "nota segura");
console.log(`OK golden_v1_schema2.vault (contrasena): esquema 2, ${v2.entries.length} entradas`);
const v3 = open(load("golden_v1_schema3.vault"), 32, password);
const [project, account] = v3.groups;
check(v3.schema === 3 && project.name === "Proyecto" && project.color === "teal" && account.name === "Cuenta personal", "grupos");
check(JSON.stringify(v3.entries.map((e) => e.groups)) === JSON.stringify([[project.id, account.id], [project.id], []]), "asignaciones");
// Nada de lo anterior puede leerse en el archivo cifrado.
const raw = load("golden_v1_schema3.vault");
check(["Proyecto", "Cuenta personal", "Web de ejemplo", "ana@example.com", project.id].every((t) => !raw.includes(t)), "grupos en claro");
console.log(`OK golden_v1_schema3.vault (contrasena): esquema 3, ${v3.groups.length} grupos, ${v3.entries.length} entradas`);
