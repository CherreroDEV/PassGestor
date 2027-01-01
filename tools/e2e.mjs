// Prueba de extremo a extremo de la app real en Windows, sin dependencias.
//   1. npm run e2e:build
//   2. node tools/e2e.mjs [carpeta para capturas]
// La compilacion `e2e` admite depuracion remota y sustituye dialogos y portapapeles.
import { execFileSync, spawn } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const PORT = 9333;
const PASSWORD = "caballo-correcto-grapa-bateria";
const PEM = "-----BEGIN PRIVATE KEY-----\nlinea dos\n\n-----END PRIVATE KEY-----\n";
const folder = mkdtempSync(join(tmpdir(), "passgestor-e2e-"));
const shots = process.argv[2];
if (shots) mkdirSync(shots, { recursive: true });
const exe = join(folder, "passgestor.exe");
copyFileSync(new URL("../src-tauri/target/e2e/release/passgestor.exe", import.meta.url), exe);
writeFileSync(join(folder, "portable.flag"), "");
const vaultFile = join(folder, "Prueba.vault");
const dialog = (path) => writeFileSync(join(folder, "dialog.txt"), path);
const clipboard = () => readFileSync(join(folder, "clipboard.txt"), "utf8");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const powershell = (code) => execFileSync("powershell", ["-NoProfile", "-Command", code], { encoding: "utf8" }).trim();

// Solo se admite una instancia: otra abierta recibiria las ordenes de esta prueba.
if (powershell("@(Get-Process passgestor -ErrorAction SilentlyContinue).Count") !== "0") {
  rmSync(folder, { recursive: true, force: true });
  console.error("Cierra antes PassGestor (tambien en los iconos ocultos)");
  process.exit(1);
}
const app = spawn(exe, {
  env: { ...process.env, PASSGESTOR_E2E_FOLDER: folder, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${PORT}` },
  stdio: "ignore",
});
let passed = 0;
const check = (ok, what) => {
  if (!ok) throw new Error(`FALLO: ${what}`);
  passed++;
  console.log(`  ok  ${what}`);
};

let socket, seq = 0;
const waiting = new Map();
const violations = [];
async function connect() {
  for (let i = 0; i < 100; i++) {
    try {
      const pages = await (await fetch(`http://127.0.0.1:${PORT}/json`)).json();
      const page = pages.find((p) => p.type === "page" && p.url.startsWith("http://tauri.localhost"));
      if (page) {
        socket = new WebSocket(page.webSocketDebuggerUrl);
        await new Promise((r, j) => { socket.onopen = r; socket.onerror = j; });
        socket.onmessage = (m) => {
          const d = JSON.parse(m.data);
          if (d.id) { waiting.get(d.id)?.(d); waiting.delete(d.id); }
          if (d.method === "Runtime.exceptionThrown") violations.push(d.params.exceptionDetails.exception?.description ?? d.params.exceptionDetails.text);
        };
        await send("Runtime.enable");
        return;
      }
    } catch { /* aun no ha arrancado */ }
    await sleep(100);
  }
  throw new Error("la app no responde");
}
const send = (method, params = {}) => new Promise((r) => {
  const id = ++seq;
  waiting.set(id, r);
  socket.send(JSON.stringify({ id, method, params }));
});
async function run(code) {
  const r = await send("Runtime.evaluate", { expression: `(async()=>{${code}})()`, awaitPromise: true, returnByValue: true });
  if (r.result?.exceptionDetails) throw new Error(`${r.result.exceptionDetails.exception?.description}\n${code}`);
  return r.result?.result?.value;
}
async function until(code, what) {
  for (let i = 0; i < 80; i++) {
    // Durante una recarga el contexto deja de existir un instante.
    const ok = await Promise.race([run(`return !!(${code})`).catch(() => false), sleep(1000).then(() => false)]);
    if (ok) return;
    await sleep(100);
  }
  throw new Error(`no ocurre: ${what ?? code}\n${await run("return document.body.innerText").catch(() => "")}`);
}
const q = JSON.stringify;
const click = (text, scope = "document") => run(`
  const all=[...(${scope}).querySelectorAll('button,summary')].filter(b=>!b.disabled);
  const b=all.find(b=>b.textContent.trim()===${q(text)}||b.getAttribute('aria-label')===${q(text)})??all.find(b=>b.textContent.includes(${q(text)}));
  if(!b) throw new Error('sin boton: '+${q(text)}); b.click();`);
const fill = (name, value) => run(`
  const e=document.querySelector('[name=${q(name)}]'); if(!e) throw new Error('sin campo '+${q(name)});
  const proto=e.tagName==='TEXTAREA'?HTMLTextAreaElement:e.tagName==='SELECT'?HTMLSelectElement:HTMLInputElement;
  Object.getOwnPropertyDescriptor(proto.prototype,'value').set.call(e,${q(value)});
  e.dispatchEvent(new Event('input',{bubbles:true})); e.dispatchEvent(new Event('change',{bubbles:true}));`);
const has = (text) => until(`document.body.innerText.includes(${q(text)})`, `texto «${text}»`);
const lacks = async (text) => !(await run(`return document.documentElement.outerHTML.includes(${q(text)})||[...document.querySelectorAll('input,textarea')].some(e=>e.value.includes(${q(text)}))`));
const shot = async (name) => {
  if (!shots) return;
  await sleep(250);
  const r = await send("Page.captureScreenshot", { format: "png" });
  writeFileSync(join(shots, `${name}.png`), Buffer.from(r.result.data, "base64"));
};
const unlock = async () => {
  await until("document.querySelector('[name=password]')", "pantalla de bloqueo");
  await fill("password", PASSWORD);
  await click("Desbloquear");
  await until("document.querySelector('.vault')", "boveda abierta");
};
const expiresIn = (days) => {
  const d = new Date(Date.now() + days * 864e5);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
};

try {
  await connect();
  console.log("Creación");
  await has("Crear bóveda");
  await shot("01-inicio");
  dialog(vaultFile);
  await click("Crear bóveda");
  await until("document.querySelector('[name=password2]')");
  await fill("password", "corta"); await fill("password2", "corta"); await click("Crear bóveda");
  await has("demasiado débil");
  check(true, "rechaza una contraseña maestra débil");
  await fill("password", PASSWORD); await fill("password2", "otra"); await click("Crear bóveda");
  await has("no coinciden");
  check(await run("return document.querySelector('[name=password]').value===''"), "vacía los campos al enviar");
  await fill("password", PASSWORD); await fill("password2", PASSWORD);
  await shot("02-crear");
  await click("Crear bóveda");
  await has("Guarda tu clave de recuperación");
  const recovery = await run("return document.querySelector('.recovery').innerText.trim()");
  check(/^([0-9A-Z]{4}-){8}[0-9A-Z]{4}$/.test(recovery), "muestra la clave de recuperación");
  await shot("03-recuperacion");
  await run("document.querySelector('dialog input').click()");
  await sleep(50); await click("Continuar");
  await until("document.querySelector('.vault')");
  check(readdirSync(folder).includes("Prueba.vault.lock"), "bloquea el archivo mientras está abierta");

  console.log("Entradas");
  const create = async (kind) => { await click("Nueva entrada"); await until("document.querySelector('.kinds')"); await click(kind, "document.querySelector('.kinds')"); await until("document.querySelector('.editor')"); };
  const save = async (title) => { await click("Guardar"); await until(`document.querySelector('.entry h1')?.innerText===${q(title)}`, `guardar ${title}`); };
  await create("Contraseña");
  await fill("title", "Correo"); await fill("username", "ana@example.com"); await fill("urls", "https://mail.example.com");
  await fill("totp", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
  await click("Generar"); await until("document.querySelector('dialog .secret')");
  await shot("04-generar");
  const generated = await run("return document.querySelector('dialog .secret').innerText");
  await click("Usar esta contraseña"); await save("Correo");
  await has("131 bits de entropía");
  check(await lacks(generated), "el detalle no contiene la contraseña hasta revelarla");
  await until("document.querySelector('.digits')");
  check(/^\d{3} \d{3}$/.test(await run("return document.querySelector('.digits').innerText")), "muestra el código 2FA");
  await click("Mostrar Contraseña"); await until("document.querySelector('.entry .secret')");
  check((await run("return document.querySelector('.entry .secret').innerText")) === generated, "revela la contraseña generada");
  await shot("05-login");
  await click("Ocultar Contraseña");
  await until("!document.querySelector('.entry .secret')");

  await create("Clave de API o token");
  await fill("title", "OpenAI"); await fill("provider", "OpenAI"); await fill("environment", "prod"); await fill("expiresAt", expiresIn(10));
  await fill("keyId", "org-123"); await fill("secret", "sk-prueba-uno"); await fill("variable", "OPENAI_API_KEY");
  await fill("refreshToken", "refresco-uno"); await fill("scopes", "chat:read, models");
  await shot("06-editar-api");
  await save("OpenAI");
  check(await lacks("sk-prueba-uno"), "el token permanece oculto");
  await click("Copiar VARIABLE=secreto"); await has("Copiado");
  check(clipboard() === "OPENAI_API_KEY=sk-prueba-uno", "copia VARIABLE=secreto");
  check(await lacks("sk-prueba-uno"), "copiar no expone el token a la interfaz");
  await shot("07-api");
  await run("[...document.querySelectorAll('.row')].find(r=>r.innerText.startsWith('Secreto')).querySelector('[aria-label=Copiar]').click()");
  await sleep(300);
  check(clipboard() === "sk-prueba-uno", "copia el secreto puro");
  await click("Editar"); await until("document.querySelector('.editor')");
  check((await run("return document.querySelector('[name=secret]').value")) === "", "editar no carga el token");
  await fill("secret", "sk-prueba-dos"); await save("OpenAI");
  await has("Rotaciones (1)"); await click("Rotaciones");
  await run("document.querySelector('details [aria-label^=Mostrar]').click()");
  await until("document.querySelector('details .secret')?.innerText==='sk-prueba-uno'", "rotación anterior");
  check(true, "conserva el token anterior en las rotaciones");
  await run("[...document.querySelectorAll('.row')].find(r=>r.innerText.startsWith('Token secundario')).querySelector('[aria-label=Copiar]').click()");
  await sleep(300);
  check(clipboard() === "refresco-uno", "editar sin tocar el token secundario lo conserva");

  await create("Clave de API o token");
  await fill("title", "Token viejo"); await fill("secret", "sk-prueba-dos"); await fill("environment", "custom"); await until("document.querySelector('[name=custom-environment]')");
  await fill("custom-environment", "demo"); await fill("expiresAt", expiresIn(-3)); await save("Token viejo");
  await has("Caducó el");

  await create("Nota segura");
  await fill("title", "Clave SSH"); await fill("content", PEM); await save("Clave SSH");
  check(await lacks("BEGIN PRIVATE"), "la nota permanece oculta");
  await click("Mostrar Contenido"); await until("document.querySelector('.entry pre')");
  check((await run("return document.querySelector('.entry pre').textContent")) === PEM, "la nota conserva los saltos de línea");
  await shot("08-nota");
  await click("Editar"); await until(`document.querySelector('[name=content]')?.value===${q(PEM)}`, "carga la nota para editar");
  await click("Bloquear"); // con una edición en curso
  await until("document.querySelector('.lockscreen')", "bloqueo manual");
  check(await lacks("BEGIN PRIVATE"), "bloquear borra la nota que se estaba editando");
  check(!readdirSync(folder).includes("Prueba.vault.lock"), "libera el archivo al bloquear");
  await shot("09-bloqueada");

  console.log("Desbloqueo");
  await fill("password", "incorrecta"); await click("Desbloquear"); await has("incorrecta");
  check(true, "rechaza una contraseña incorrecta");
  await unlock();
  await click("Salud"); await has("Tokens caducados"); await has("Caducan en menos de 30 días"); await has("Secretos repetidos");
  check(true, "la auditoría detecta caducados, próximos y repetidos");
  await shot("10-salud");
  await click("Generador"); await until("document.querySelector('.made .secret')"); await until("document.querySelector('[name=use-symbols]')");
  const made = () => run("return document.querySelector('.made .secret').innerText");
  const bits = () => run("return parseFloat(document.querySelector('.made small').innerText.replace(',','.'))");
  const full = await bits();
  await run("document.querySelector('[name=use-symbols]').click()");
  await until("/^[A-Za-z0-9]{20}$/.test(document.querySelector('.made .secret')?.innerText)", "sin simbolos");
  check((await bits()) < full && !(await run("return !!document.querySelector('[name=symbols]')")), "un interruptor quita los símbolos");
  await fill("exclude", "aeiouAEIOU0123"); await sleep(250);
  for (let i = 0; i < 15; i++) {
    await click("Generar otra"); await sleep(40); await until("document.querySelector('.made .secret')");
    if (/[aeiou0-3]/i.test(await made())) throw new Error("FALLO: aparece un carácter excluido");
  }
  check(true, "los caracteres excluidos no aparecen");
  await run("document.querySelector('[name=use-symbols]').click()"); await until("document.querySelector('[name=symbols]')");
  await shot("21-generador-opciones");
  await fill("exclude", ""); await click("Frase de palabras");
  await until("document.querySelector('.made .secret')?.innerText.split('-').length===7"); await shot("11-generador");
  await click("Acerca de"); await has("victordargallo"); await has("La lista ha sido modificada");
  check(true, "«Acerca de» muestra las atribuciones"); await shot("12-acerca");

  console.log("Agrupaciones");
  const rail = "document.querySelector('.rail')", modal = "document.querySelector('dialog')";
  const listed = () => run("return [...document.querySelectorAll('.list li strong')].map(e=>e.textContent)");
  const shows = (titles) => until(`JSON.stringify([...document.querySelectorAll('.list li strong')].map(e=>e.textContent))===${q(JSON.stringify(titles))}`, `lista ${titles}`);
  const counts = () => run("return Object.fromEntries([...document.querySelectorAll('.counted')].map(b=>[b.title,b.querySelector('.count').textContent]))");
  const closed = () => until("!document.querySelector('dialog')", "cerrar dialogo");
  const newGroup = async (name, description) => {
    await click("Nuevo grupo", rail); await until("document.querySelector('[name=group-name]')");
    await fill("group-name", name); await fill("group-description", description); await click("Azul", modal); await sleep(50);
    await click("Crear grupo", modal);
  };
  await click("Todo", rail);
  await create("Contraseña"); await fill("title", "Foro"); await fill("username", " Ana@Example.COM "); await save("Foro");
  await newGroup("Proyecto web", "Todo lo del sitio nuevo"); await has("Este grupo está vacío"); await has("Todo lo del sitio nuevo");
  await newGroup("Cuenta personal", ""); await closed();
  await newGroup("cuenta PERSONAL", ""); await has("ya existe un grupo con ese nombre");
  check(true, "crea grupos y rechaza nombres repetidos");
  await click("Cancelar", modal); await closed();
  await click("Todo", rail); await shows(["Clave SSH", "Correo", "Foro", "OpenAI", "Token viejo"]);
  const total = (await listed()).length;
  await click("OpenAI", "document.querySelector('.list')"); await has("org-123");
  await click("Organizar"); await until("document.querySelectorAll('.picker input').length===2");
  await run("document.querySelectorAll('.picker input')[0].click()"); await sleep(50);
  await run("document.querySelectorAll('.picker input')[1].click()"); await sleep(50);
  await shot("18-organizar");
  await click("Guardar grupos", modal); await closed();
  await until("document.querySelectorAll('.entry .tags .dot').length===2", "dos grupos en la entrada");
  let n = await counts();
  check(n["Proyecto web"] === "1" && n["Cuenta personal"] === "1" && (await listed()).length === total, "una entrada está en dos grupos sin duplicarse");
  await click("Proyecto web", rail); await shows(["OpenAI"]);
  await create("Nota segura"); await fill("title", "Apuntes"); await fill("content", "texto"); await save("Apuntes");
  await shows(["Apuntes", "OpenAI"]);
  check(true, "una entrada creada dentro de un grupo queda en él");
  await shot("19-grupo");
  await fill("filter-kind", "api_key"); await shows(["OpenAI"]);
  await fill("filter-environment", "prod"); await shows(["OpenAI"]);
  await fill("filter-environment", "demo"); await shows([]);
  await fill("filter-environment", ""); await fill("filter-kind", "");
  await run("const e=document.querySelector('[type=search]');Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e,'apun');e.dispatchEvent(new Event('input',{bubbles:true}))");
  await shows(["Apuntes"]);
  check(true, "búsqueda y filtros por tipo y entorno funcionan dentro del grupo");
  await run("const e=document.querySelector('[type=search]');Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e,'');e.dispatchEvent(new Event('input',{bubbles:true}))");
  await shows(["Apuntes", "OpenAI"]);
  await click("Bajar grupo");
  await until("[...document.querySelectorAll('.counted')].map(b=>b.title).slice(0,2).join()==='Cuenta personal,Proyecto web'", "reordenar");
  check(true, "reordena los grupos");
  await click("Editar grupo"); await until("document.querySelector('[name=group-name]')"); await fill("group-name", "Proyecto Alfa"); await click("Guardar grupo", modal);
  await until("document.querySelector('.grouphead h2')?.innerText==='Proyecto Alfa'", "renombrar");
  check(true, "renombra un grupo conservando sus entradas");
  await click("Sin grupo", rail); await shows(["Clave SSH", "Correo", "Foro", "Token viejo"]);
  check(true, "filtra las entradas sin grupo");
  await click("Por correo", rail); await click("ana@example.com", rail); await shows(["Correo", "Foro"]);
  n = await counts();
  check(n["ana@example.com"] === "2" && !("Ana@Example.COM" in n), "agrupa por correo sin distinguir mayúsculas, con su contador");
  await shot("20-correo");
  await click("Proyecto Alfa", rail); await until("document.querySelector('.grouphead')");
  await click("Eliminar grupo"); await has("no se borran"); await click("Eliminar grupo", modal); await closed();
  await shows(["Apuntes", "Clave SSH", "Correo", "Foro", "OpenAI", "Token viejo"]);
  n = await counts();
  check(!("Proyecto Alfa" in n) && n["Cuenta personal"] === "1" && n["Sin grupo"] === "5", "eliminar un grupo conserva todas sus entradas y el otro grupo");
  await click("Bloquear"); await until("document.querySelector('.lockscreen')");
  check((await lacks("Cuenta personal")) && (await lacks("ana@example.com")), "bloquear borra de la interfaz grupos y correos");
  await unlock(); await until("document.querySelector('.counted[title=\"Cuenta personal\"] .count')?.textContent==='1'", "grupos tras desbloquear");
  check(true, "los grupos se conservan en la bóveda");

  console.log("Importación");
  await click("Ajustes"); await has("Importar y exportar"); await shot("13-ajustes");
  writeFileSync(join(folder, "datos.csv"), "Title,Username,Password\nImportada,leo,clave-importada\n");
  dialog(join(folder, "datos.csv"));
  await click("Importar de KeePass o Bitwarden"); await has("Revisa la importación"); await click("Importar", "document.querySelector('dialog')");
  await has("sin cifrar"); await shot("14-importada");
  check(true, "advierte de que hay que borrar el archivo importado");
  await click("Entendido");
  await run("const s=document.querySelector('select[class=\"\"],.settings select'); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype,'value').set.call(s,'30'); s.dispatchEvent(new Event('change',{bubbles:true}));");
  await sleep(400);

  console.log("Aislamiento");
  const isolation = await run(`
    const out={};
    out.fetch=await fetch('https://example.com').then(()=>'PASA',()=>'bloqueado');
    out.ipc=await fetch('http://ipc.localhost/app_status',{method:'POST'}).then(()=>'PASA',()=>'bloqueado');
    out.image=await new Promise(r=>{const i=new Image();i.onload=()=>r('PASA');i.onerror=()=>r('bloqueado');i.src='https://example.com/x.png'});
    out.socket=await new Promise(r=>{try{const w=new WebSocket('wss://example.com');w.onopen=()=>r('PASA');w.onerror=()=>r('bloqueado')}catch{r('bloqueado')}});
    out.inline=(()=>{const s=document.createElement('script');s.textContent='window.__x=1';document.head.append(s);return window.__x?'PASA':'bloqueado'})();
    out.popup=window.open('https://example.com')===null?'bloqueado':'PASA';
    out.storage=localStorage.length+sessionStorage.length+document.cookie.length;
    out.global=typeof window.__TAURI__;
    const call=(c,a)=>window.__TAURI_INTERNALS__.invoke(c,a).then(()=>'PASA',()=>'denegado');
    out.core=await call('plugin:window|set_title',{label:'main',value:'x'});
    out.path=await call('plugin:path|resolve_directory',{directory:1});
    out.emit=await call('plugin:event|emit',{event:'x'});
    out.type=await call('vault_unlock',{reference:'C:\\\\x.vault',password:'x'});
    return out;`);
  for (const k of ["fetch", "ipc", "image", "socket", "inline", "popup"]) check(isolation[k] === "bloqueado", `bloqueado: ${k}`);
  for (const k of ["core", "path", "emit", "type"]) check(isolation[k] === "denegado", `IPC denegado: ${k}`);
  check(isolation.storage === 0 && isolation.global === "undefined", "sin almacenamiento del navegador ni API global");
  await run("setTimeout(()=>{location.href='https://example.com/'},0)"); await sleep(800);
  check((await run("return location.host")) === "tauri.localhost", "no se puede navegar fuera de la app");

  console.log("Bloqueo automático");
  await click("Todo"); await click("Correo"); await has("ana@example.com"); await shot("15-todo");
  const idle = Date.now();
  for (let i = 0; i < 45 && !(await run("return !!document.querySelector('.toast.warning')").catch(() => false)); i++) await sleep(1000);
  await shot("16-aviso");
  for (let i = 0; i < 25 && !(await run("return !!document.querySelector('.lockscreen')").catch(() => false)); i++) await sleep(1000);
  await has("Se bloqueó por inactividad");
  check(Date.now() - idle > 20_000, "se bloquea por inactividad, con aviso previo");
  await unlock();
  const win32 = `Add-Type -Name W -Namespace N -MemberDefinition '[DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowW(string c,string t);[DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h,int n);[DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);[DllImport("user32.dll")] public static extern IntPtr SendMessageW(IntPtr h,uint m,IntPtr w,IntPtr l);[DllImport("user32.dll")] public static extern bool GetWindowDisplayAffinity(IntPtr h,out uint a);';`;
  const main = `(Get-Process -Id ${app.pid}).MainWindowHandle`;
  check(powershell(`${win32} $a=0; [void][N.W]::GetWindowDisplayAffinity(${main},[ref]$a); $a`) === "17", "la ventana queda excluida de las capturas");
  powershell(`${win32} $h=${main}; [void][N.W]::ShowWindow($h,6); Start-Sleep -Milliseconds 900; [void][N.W]::ShowWindow($h,9)`);
  await has("Se bloqueó al minimizar");
  check(true, "se bloquea al minimizar");
  await unlock();
  powershell(`${win32} [void][N.W]::SendMessageW([N.W]::FindWindowW('PassGestorSessionEvents','PassGestorSessionEvents'),0x2B1,[IntPtr]7,[IntPtr]0)`);
  await has("junto con Windows");
  check(true, "se bloquea con la sesión de Windows");

  console.log("Windows Hello (simulado)");
  const answer = (text) => writeFileSync(join(folder, "hello.txt"), text);
  const keys = () => readdirSync(folder).filter((f) => f.startsWith("PassGestor-"));
  check(!(await run("return !!document.querySelector('.hello')")), "desactivado por defecto");
  await unlock(); await click("Ajustes"); await has("Activar Windows Hello"); await shot("22-hello-ajustes");
  const enable = async (password) => { await click("Activar Windows Hello", "document.querySelector('.settings')"); await until("document.querySelector('[name=days]')"); await fill("current", password); await click("Activar", "document.querySelector('dialog')"); };
  await enable("incorrecta"); await has("incorrecta. Revisa"); await click("Cancelar", "document.querySelector('dialog')");
  answer("cancelar"); await enable(PASSWORD); await has("se ha cancelado"); await click("Cancelar", "document.querySelector('dialog')");
  check(keys().length === 0 && !readdirSync(join(folder, "PassGestorData")).includes("hello.json"), "exige la contraseña maestra, y cancelar no deja rastro");
  answer("aceptar"); await enable(PASSWORD); await has("Activado en este equipo");
  check(keys().length === 1, "se activa con una clave propia");
  await shot("23-hello-activado");
  await click("Bloquear"); await until("document.querySelector('.hello')"); await sleep(300);
  check(await run("return !!document.querySelector('.lockscreen')"), "no se abre solo después de bloquear");
  await shot("24-hello-bloqueo");
  answer("cancelar"); await click("Desbloquear con Windows Hello"); await has("se ha cancelado");
  answer("aceptar"); await click("Desbloquear con Windows Hello"); await until("document.querySelector('.vault')", "abrir con Windows Hello");
  check(true, "abre la bóveda sin escribir la contraseña");
  await click("Ajustes"); await has("Activado en este equipo"); await click("Cambiar la contraseña maestra"); await until("document.querySelector('[name=next2]')");
  await fill("current", PASSWORD); await fill("next", `${PASSWORD}-hello`); await fill("next2", `${PASSWORD}-hello`); await click("Cambiar contraseña", "document.querySelector('dialog')");
  await until("document.querySelector('.recovery')", "clave nueva"); const renewed = await run("return document.querySelector('.recovery').innerText.trim()");
  await run("document.querySelector('dialog input').click()"); await sleep(50); await click("Continuar");
  await has("¿Eliminar también las copias antiguas?"); await click("Conservarlas"); await has("Activar Windows Hello");
  check(keys().length === 0, "cambiar la contraseña maestra revoca Windows Hello");
  await enable(`${PASSWORD}-hello`); await has("Activado en este equipo"); await click("Desactivar Windows Hello"); await has("Activar Windows Hello");
  check(keys().length === 0, "se puede desactivar");
  await click("Bloquear"); await until("document.querySelector('.lockscreen')"); await sleep(200);
  check(!(await run("return !!document.querySelector('.hello')")), "desactivado, vuelve a pedir la contraseña");

  console.log("Iconos ocultos");
  const handle = powershell(main), visible = () => powershell(`${win32} [N.W]::IsWindowVisible([IntPtr]${handle})`) === "True";
  // Abrir el programa otra vez hace lo mismo que pulsar el icono.
  const reopen = () => execFileSync(exe, { env: { ...process.env, PASSGESTOR_E2E_FOLDER: folder }, stdio: "ignore", timeout: 10_000 });
  const close = () => powershell(`${win32} [void][N.W]::SendMessageW([IntPtr]${handle},0x10,[IntPtr]0,[IntPtr]0)`);
  const SECOND = `${PASSWORD}-hello`;
  await fill("password", SECOND); await click("Desbloquear"); await until("document.querySelector('.vault')");
  await click("Ajustes"); await until("document.querySelector('[name=tray]')");
  check(!(await run("return document.querySelector('[name=tray]').checked")), "los iconos ocultos vienen desactivados");
  await run("document.querySelector('[name=tray]').click()"); await until("document.querySelector('[name=tray]').checked");
  await has("junto al reloj"); await run("document.querySelector('[name=tray]').scrollIntoView({block:'center'})"); await shot("25-iconos-ocultos");
  close(); await sleep(800);
  check(app.exitCode === null && !visible(), "cerrar la ventana la oculta sin salir");
  await has("Se bloqueó al ocultar");
  check(!readdirSync(folder).includes("Prueba.vault.lock"), "al ocultarla se bloquea, si así está configurado");
  reopen(); await sleep(500);
  check(visible(), "se vuelve a abrir la misma ventana");
  await fill("password", SECOND); await click("Desbloquear"); await until("document.querySelector('.vault')");
  await click("Ajustes"); await until("document.querySelector('[name=tray]')");
  await run("[...document.querySelectorAll('.check')].find(c=>c.innerText.startsWith('Bloquear al minimizar')).querySelector('input').click()"); await has("sigue abierta hasta que pase");
  close(); await sleep(800); reopen(); await sleep(500);
  check(visible() && (await run("return !!document.querySelector('.vault')")), "con el bloqueo al ocultar desactivado, sigue abierta");
  await enable(SECOND); await has("Activado en este equipo");
  await click("Bloquear"); await until("document.querySelector('.hello')"); await sleep(300);
  close(); await sleep(500); reopen(); await until("document.querySelector('.vault')", "Hello al abrir desde el icono");
  check(true, "al abrirla desde el icono, ofrece Windows Hello directamente");
  await click("Ajustes"); await until("document.querySelector('[name=tray]')"); await has("Activado en este equipo"); await click("Desactivar Windows Hello"); await has("Activar Windows Hello");
  await run("document.querySelector('[name=tray]').click()"); await until("!document.querySelector('[name=tray]').checked");
  await click("Bloquear"); await until("document.querySelector('.lockscreen')");

  console.log("Recuperación y portapapeles");
  await click("He olvidado la contraseña"); await until("document.querySelector('[name=key]')");
  await fill("key", renewed.toLowerCase()); await fill("password", `${PASSWORD}-2`); await fill("password2", `${PASSWORD}-2`);
  await click("Recuperar bóveda"); await has("Guarda tu clave de recuperación");
  check((await run("return document.querySelector('.recovery').innerText.trim()")) !== renewed, "recuperar emite una clave nueva");
  await run("document.querySelector('dialog input').click()"); await sleep(50); await click("Continuar"); await until("document.querySelector('.vault')");
  await has("Importada"); await click("Importada"); await has("leo");
  await run("[...document.querySelectorAll('.row')].find(r=>r.innerText.startsWith('Contraseña')).querySelector('[aria-label=Copiar]').click()");
  await sleep(300); check(clipboard() === "clave-importada", "copia una contraseña importada");
  await sleep(20_500); check(clipboard() === "", "el portapapeles se borra a los 20 s");
  await click("Ajustes"); await until("document.querySelector('.settings')");
  await run("const s=[...document.querySelectorAll('.settings select')].at(-1); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype,'value').set.call(s,'light'); s.dispatchEvent(new Event('change',{bubbles:true}));");
  await until("document.documentElement.dataset.theme==='light'"); await click("Claves de API"); await click("OpenAI"); await has("org-123"); await shot("17-claro");
  const raw = readFileSync(vaultFile);
  check(!["Importada", "OpenAI", "sk-prueba", "PRIVATE", "Cuenta personal", "Proyecto", "ana@"].some((t) => raw.includes(t)), "el archivo no contiene texto legible");
  check(!/sk-prueba|clave-importada|ana@|Cuenta personal|Proyecto/.test(readFileSync(join(folder, "PassGestorData", "settings.json"), "utf8")), "la configuración no contiene datos de la bóveda");
  check(violations.length === 0, `sin excepciones en la interfaz ${violations.join("\n")}`);
  powershell(`(Get-Process -Id ${app.pid}).CloseMainWindow() | Out-Null`);
  for (let i = 0; i < 50 && app.exitCode === null; i++) await sleep(100);
  check(app.exitCode === 0 && !readdirSync(folder).includes("Prueba.vault.lock"), "cierra limpiamente");
  console.log(`\n${passed} comprobaciones superadas`);
} catch (e) {
  console.error(e.message);
  await shot("fallo").catch(() => {});
  process.exitCode = 1;
} finally {
  socket?.close();
  if (app.exitCode === null) app.kill();
  await sleep(1500);
  rmSync(folder, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
}
