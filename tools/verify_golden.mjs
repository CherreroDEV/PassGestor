// Verificacion independiente del formato: descifra el archivo de referencia siguiendo
// docs/FASE-1-ESPECIFICACION.md con OpenSSL (Node) y HChaCha20 escrito aqui.
// No usa nada del codigo Rust. Solo desarrollo. Uso: node tools/verify_golden.mjs
import { argon2Sync, createDecipheriv, createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const dir = new URL("../crates/vault-core/tests/data/", import.meta.url);
const file = readFileSync(new URL("golden_v1.vault", dir));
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

function open(offset, secret) {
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

// Base32 Crockford: 32 simbolos de clave y 4 de control.
const bits = [...recoveryText].map((c) => "0123456789ABCDEFGHJKMNPQRSTVWXYZ".indexOf(c).toString(2).padStart(5, "0")).join("");
const recovery = Buffer.from(bits.slice(0, 160).match(/.{8}/g).map((b) => parseInt(b, 2)));
const digest = createHash("sha256").update("PassGestor/v1/recovery-check").update(recovery).digest();
const control = [...digest.subarray(0, 3)].map((b) => b.toString(2).padStart(8, "0")).join("").slice(0, 20);
if (control !== bits.slice(160)) throw new Error("control de la clave de recuperacion incorrecto");

for (const [name, payload] of [["contrasena", open(32, password)], ["recuperacion", open(160, recovery)]]) {
  const e = payload.entries[0];
  if (payload.name !== "Referencia" || e.title !== "Correo" || e.password !== 'p"ñ\\1') throw new Error(name);
  console.log(`OK (${name}): esquema ${payload.schema}, revision ${payload.revision}, ${payload.entries.length} entrada`);
}
