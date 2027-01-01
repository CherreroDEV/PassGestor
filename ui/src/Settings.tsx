import { type FormEvent, useEffect, useState } from "react";
import { api, type HelloStatus, type Preview, type Security, type Status, type Theme } from "./ipc";
import { Check, Dialog, Input, NewPassword, Problem, RecoveryKey, take, takeNew, useAction } from "./ui";
import type { Shared } from "./Vault";

type Task = "hello" | "password" | "recovery" | "revoke" | "kdf" | "purge" | "export";
const FORMATS: Record<string, string> = { BitwardenJson: "Bitwarden (JSON)", BitwardenCsv: "Bitwarden (CSV)", KeePassCsv: "KeePass (CSV)" };
const DAYS: [number, string][] = [[1, "1 día"], [7, "7 días"], [14, "14 días"], [30, "30 días"], [90, "90 días"]];
const TITLES: Record<Task, string> = {
  hello: "Activar Windows Hello",
  password: "Cambiar la contraseña maestra",
  recovery: "Crear una clave de recuperación",
  revoke: "Revocar la clave de recuperación",
  kdf: "Reforzar la derivación de clave",
  purge: "Eliminar las copias de seguridad",
  export: "Exportar una copia cifrada",
};

export function Settings({ status, refresh, notify, copied }: Shared & { status: Status; refresh: () => Promise<void> }) {
  const [security, setSecurity] = useState<Security | null>(null);
  const [hello, setHello] = useState<HelloStatus | null>(null);
  const [task, setTask] = useState<Task | null>(null);
  const [key, setKey] = useState<string | null>(null);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [imported, setImported] = useState<number | null>(null);
  const [offerPurge, setOfferPurge] = useState(false);
  const page = useAction();
  const dialog = useAction();
  useEffect(() => void page.run(async () => { setSecurity(await api.settings()); setHello(await api.hello(null)); }), [page.run]);

  const save = (next: Security) => page.run(async () => {
    await api.updateSettings(next);
    setSecurity(next);
  });
  const theme = (t: Theme) => page.run(async () => { await api.setTheme(t); await refresh(); });
  const begin = (t: Task) => { dialog.setError(""); setOfferPurge(false); setTask(t); };

  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    void dialog.run(async () => {
      const current = take(form, "current");
      if (task === "password") {
        const made = await api.changePassword(current, takeNew(form, "next"));
        setKey(made.recoveryKey);
        setOfferPurge(true);
        notify(made.helloRevoked ? "Contraseña maestra cambiada. Windows Hello se ha desactivado: actívalo otra vez si quieres." : "Contraseña maestra cambiada.");
      } else if (task === "recovery" || task === "revoke") {
        const made = await api.setRecovery(current, task === "recovery");
        setKey(made.recoveryKey);
        const revoked = task === "revoke" ? "Clave de recuperación revocada." : "";
        if (revoked || made.helloRevoked) notify(`${revoked} ${made.helloRevoked ? "Windows Hello se ha desactivado: actívalo otra vez si quieres." : ""}`.trim());
      } else if (task === "hello") {
        await api.helloEnable(current, Number(new FormData(form).get("days")));
        notify("Windows Hello activado en este equipo.");
      } else if (task === "kdf") {
        await api.upgradeKdf(current, Number(new FormData(form).get("memory")), 3);
        notify("Derivación de clave actualizada.");
      } else if (task === "purge") {
        notify(`Copias eliminadas: ${await api.purgeBackups(current)}.`);
      } else if (task === "export") {
        const name = await api.exportEncrypted(current, takeNew(form, "next"));
        if (name) notify(`Exportada como «${name}».`);
      }
      setTask(null);
      setHello(await api.hello(null));
      await refresh();
    });
  };

  if (!security) return <Problem text={page.error} />;
  const number = (key: "autolock_secs" | "clipboard_secs", options: [number, string][]) => (
    <select value={security[key]} onChange={(e) => save({ ...security, [key]: Number(e.target.value) })}>
      {options.map(([v, label]) => <option key={v} value={v}>{label}</option>)}
    </select>
  );
  return (
    <div className="settings">
      <h1>Ajustes</h1>
      <Problem text={page.error} />
      <section>
        <h2>Bloqueo y portapapeles</h2>
        <label className="pick">Bloquear tras inactividad {number("autolock_secs", [[30, "30 segundos"], [60, "1 minuto"], [300, "5 minutos"], [900, "15 minutos"], [1800, "30 minutos"], [3600, "1 hora"]])}</label>
        <label className="pick">Borrar el portapapeles tras {number("clipboard_secs", [[5, "5 segundos"], [10, "10 segundos"], [20, "20 segundos"], [30, "30 segundos"], [60, "1 minuto"], [120, "2 minutos"]])}</label>
        <Check label="Bloquear al minimizar u ocultar la ventana" checked={security.lock_on_minimize} onChange={(e) => save({ ...security, lock_on_minimize: e.target.checked })} />
        <Check label="Ocultar la ventana en capturas y pantalla compartida" checked={security.block_capture} onChange={(e) => save({ ...security, block_capture: e.target.checked })} />
        <p className="hint">Al bloquear o suspender Windows, la bóveda se bloquea siempre.</p>
      </section>
      <section>
        <h2>Windows Hello</h2>
        {hello && !hello.available && !hello.enabled && <p className="hint">No disponible: hace falta un equipo con TPM 2.0 y tener configurada la huella, la cara o el PIN en los ajustes de Windows.</p>}
        {hello && hello.available && !hello.enabled && (
          <>
            <p>Abre la bóveda con tu huella, tu cara o tu PIN de Windows, solo en este equipo. La contraseña maestra seguirá funcionando.</p>
            <div className="stack"><button type="button" onClick={() => begin("hello")}>{TITLES.hello}</button></div>
          </>
        )}
        {hello?.enabled && (
          <>
            <p>Activado en este equipo.</p>
            <label className="pick">Pedir la contraseña maestra cada <select name="hello-days" value={hello.maxDays} onChange={(e) => { const maxDays = Number(e.target.value); void page.run(async () => { await api.helloDays(maxDays); setHello({ ...hello, maxDays }); }); }}>{DAYS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
            <div className="stack"><button type="button" onClick={() => page.run(async () => { await api.helloDisable(); setHello(await api.hello(null)); notify("Windows Hello desactivado."); })}>Desactivar Windows Hello</button></div>
          </>
        )}
      </section>
      <section>
        <h2>Acceso a la bóveda</h2>
        <div className="stack">
          <button type="button" onClick={() => begin("password")}>{TITLES.password}</button>
          <button type="button" onClick={() => begin("recovery")}>{status.hasRecovery ? "Renovar la clave de recuperación" : TITLES.recovery}</button>
          {status.hasRecovery && <button type="button" onClick={() => begin("revoke")}>{TITLES.revoke}</button>}
          <button type="button" onClick={() => begin("kdf")}>{TITLES.kdf}</button>
        </div>
      </section>
      <section>
        <h2>Importar y exportar</h2>
        <div className="stack">
          <button type="button" onClick={() => page.run(async () => setPreview(await api.importOpen()))}>Importar de KeePass o Bitwarden</button>
          <button type="button" onClick={() => begin("export")}>{TITLES.export}</button>
          <button type="button" onClick={() => begin("purge")}>{TITLES.purge}</button>
        </div>
      </section>
      <section>
        <h2>Acceso rápido</h2>
        <Check label="Seguir en los iconos ocultos al cerrar la ventana" name="tray" checked={status.tray} onChange={(e) => { const on = e.target.checked; void page.run(async () => { await api.setTray(on); await refresh(); }); }} />
        {status.tray && (
          <p className="hint">
            Un clic en el icono, junto al reloj, vuelve a abrir la ventana; con el botón derecho puedes bloquear o salir.
            {security.lock_on_minimize
              ? " La bóveda se bloquea al ocultarla. Para encontrarla abierta, desactiva arriba «Bloquear al minimizar u ocultar la ventana»."
              : " La bóveda sigue abierta hasta que pase el tiempo de inactividad o se bloquee Windows."}
          </p>
        )}
      </section>
      <section>
        <h2>Apariencia</h2>
        <label className="pick">Tema <select value={status.theme} onChange={(e) => theme(e.target.value as Theme)}><option value="dark">Oscuro</option><option value="light">Claro</option></select></label>
      </section>

      {task && (
        <Dialog title={task === "recovery" && status.hasRecovery ? "Renovar la clave de recuperación" : TITLES[task]} onClose={() => setTask(null)}>
          <form onSubmit={submit}>
            {task === "hello" && <p>Quien pueda pasar Windows Hello en este equipo, por ejemplo sabiendo tu PIN, podrá abrir la bóveda. Windows te pedirá confirmarlo dos veces.</p>}
            {task === "password" && <p>La bóveda se cifra de nuevo con otra clave.{status.hasRecovery && " Recibirás también una clave de recuperación nueva."}</p>}
            {task === "recovery" && status.hasRecovery && <p>La clave anterior dejará de servir.</p>}
            {task === "revoke" && <p>Si después olvidas la contraseña maestra, no habrá forma de abrir la bóveda.</p>}
            {task === "purge" && <p>Las copias antiguas siguen abriéndose con contraseñas anteriores. Si las eliminas, no podrás volver a una versión previa.</p>}
            {task === "export" && <p>Crea un archivo independiente con su propia contraseña.</p>}
            <Input label="Contraseña maestra actual" name="current" type="password" required autoFocus />
            {task === "password" && <NewPassword name="next" label="Contraseña maestra nueva" />}
            {task === "export" && <NewPassword name="next" label="Contraseña de la copia" />}
            {task === "hello" && (
              <div className="field">
                <label htmlFor="days">Pedir la contraseña maestra cada</label>
                <select id="days" name="days" defaultValue={14}>{DAYS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
                <p className="hint">Escribirla de vez en cuando evita que la olvides.</p>
              </div>
            )}
            {task === "kdf" && (
              <div className="field">
                <label htmlFor="memory">Memoria por intento</label>
                <select id="memory" name="memory" defaultValue={256}><option value={128}>128 MiB</option><option value={256}>256 MiB</option><option value={512}>512 MiB</option><option value={1024}>1 GiB</option></select>
                <p className="hint">Más memoria encarece los ataques y alarga el desbloqueo.</p>
              </div>
            )}
            <Problem text={dialog.error} />
            <div className="actions">
              <button type="button" onClick={() => setTask(null)}>Cancelar</button>
              <button className={task === "purge" || task === "revoke" ? "danger" : "primary"} disabled={dialog.busy}>
                {dialog.busy ? "Un momento…" : { hello: "Activar", password: "Cambiar contraseña", recovery: "Crear clave", revoke: "Revocar clave", kdf: "Aplicar", purge: "Eliminar copias", export: "Elegir destino" }[task]}
              </button>
            </div>
          </form>
        </Dialog>
      )}
      {key && <RecoveryKey value={key} copied={copied} onDone={() => setKey(null)} />}
      {offerPurge && !key && !task && (
        <Dialog title="¿Eliminar también las copias antiguas?" onClose={() => setOfferPurge(false)}>
          <p>Siguen abriéndose con la contraseña anterior. Elimínalas si crees que alguien la conoce.</p>
          <div className="actions">
            <button type="button" onClick={() => setOfferPurge(false)}>Conservarlas</button>
            <button type="button" className="danger" onClick={() => begin("purge")}>Eliminar copias</button>
          </div>
        </Dialog>
      )}
      {preview && (
        <Dialog title="Revisa la importación" onClose={() => { setPreview(null); void api.importCancel(); }}>
          <p>{FORMATS[preview.format]}. Entradas: {preview.count}.</p>
          {preview.skipped > 0 && <p>Tarjetas o identidades que no se importarán, por no tener equivalente aquí: {preview.skipped}.</p>}
          {preview.invalidTotp > 0 && <p>Códigos 2FA no reconocidos, que se guardarán como campo oculto: {preview.invalidTotp}.</p>}
          <Problem text={dialog.error} />
          <div className="actions">
            <button type="button" onClick={() => { setPreview(null); void api.importCancel(); }}>Cancelar</button>
            <button type="button" className="primary" disabled={dialog.busy || preview.count === 0} onClick={() => dialog.run(async () => { setImported(await api.importCommit()); setPreview(null); })}>Importar</button>
          </div>
        </Dialog>
      )}
      {imported !== null && (
        <Dialog title="Borra ahora el archivo importado" onClose={() => setImported(null)}>
          <p>Entradas importadas: {imported}. El archivo de origen <strong>sigue en tu disco con todas tus contraseñas sin cifrar</strong>.</p>
          <p>Elimínalo con Mayús+Supr, comprueba que no quede en la Papelera ni en una carpeta sincronizada con la nube. En un SSD puede quedar rastro; BitLocker reduce ese riesgo.</p>
          <div className="actions"><button type="button" className="primary" onClick={() => setImported(null)}>Entendido</button></div>
        </Dialog>
      )}
    </div>
  );
}
