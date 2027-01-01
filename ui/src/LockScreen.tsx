import { listen } from "@tauri-apps/api/event";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { api, type HelloStatus, type Status, type VaultRef } from "./ipc";
import { Check, Dial, Icon, Input, NewPassword, Problem, RecoveryKey, take, takeNew, useAction } from "./ui";
import { formatDateTime } from "./util";

type Mode = "unlock" | "create" | "recover" | "restore";

const REASONS = {
  manual: "",
  idle: "Se bloqueó por inactividad.",
  minimized: "Se bloqueó al minimizar la ventana.",
  hidden: "Se bloqueó al ocultar la ventana.",
  system: "Se bloqueó junto con Windows.",
};

export function LockScreen(props: { status: Status; onOpen: (older: boolean) => void; copied: (s: number) => void }) {
  const { status, onOpen, copied } = props;
  const [recent, setRecent] = useState<VaultRef[] | null>(null);
  const [vault, setVault] = useState<VaultRef | null>(null);
  const [mode, setMode] = useState<Mode>("unlock");
  const [key, setKey] = useState<string | null>(null);
  const [backups, setBackups] = useState<{ id: number }[]>([]);
  const [done, setDone] = useState("");
  const [hello, setHello] = useState<HelloStatus | null>(null);
  // Solo al arrancar la aplicación: tras un bloqueo puede no haber nadie delante.
  const offer = useRef(status.lockReason === null);
  const { busy, error, run, setError } = useAction();

  useEffect(() => {
    void api.recent().then((list) => {
      setRecent(list);
      setVault(list[0] ?? null);
    });
  }, []);

  const withHello = (reference: string) => run(async () => {
    try {
      onOpen(await api.helloUnlock(reference));
    } catch (e) {
      setHello(await api.hello(reference));
      throw e;
    }
  });
  useEffect(() => {
    setHello(null);
    if (!vault) return;
    let current = true;
    void api.hello(vault.ref).then((h) => {
      if (!current) return;
      setHello(h);
      if (offer.current && h.available && h.enabled && !h.expired) void withHello(vault.ref);
      offer.current = false;
    }, () => {});
    return () => { current = false; };
  }, [vault?.ref]);

  // Al abrirla desde los iconos ocultos sí hay alguien delante: se ofrece directamente.
  const ready = mode === "unlock" && !busy && vault && hello?.available && hello.enabled && !hello.expired ? vault.ref : null;
  useEffect(() => {
    if (!ready) return;
    const stop = listen("window-opened", () => void withHello(ready));
    return () => void stop.then((s) => s());
  }, [ready]);

  const change = (next: Mode) => { setError(""); setDone(""); setMode(next); };
  const openOther = () => run(async () => {
    const chosen = await api.chooseExisting();
    if (chosen) { setVault(chosen); setMode("unlock"); }
  });
  const createNew = () => run(async () => {
    const chosen = await api.chooseNew();
    if (chosen) { setVault(chosen); setMode("create"); }
  });
  const showBackups = () => run(async () => {
    if (!vault) return;
    setBackups(await api.backups(vault.ref));
    setMode("restore");
  });
  const forget = () => run(async () => {
    if (!vault) return;
    await api.forget(vault.ref);
    const list = await api.recent();
    setRecent(list);
    setVault(list[0] ?? null);
  });

  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    if (!vault) return;
    void run(async () => {
      if (mode === "unlock") return onOpen(await api.unlock(vault.ref, take(form, "password")));
      if (mode === "restore") {
        const id = Number(new FormData(form).get("backup"));
        await api.restoreBackup(vault.ref, id, take(form, "password"));
        change("unlock");
        return setDone("Copia restaurada. Ya puedes desbloquear la bóveda.");
      }
      const made = mode === "create"
        ? await api.create(vault.ref, takeNew(form), new FormData(form).has("recovery"))
        : await api.recover(vault.ref, take(form, "key"), takeNew(form));
      if (made.recoveryKey) setKey(made.recoveryKey);
      else onOpen(false);
    });
  };

  if (!recent) return null;
  const listed = vault && !recent.some((r) => r.ref === vault.ref) ? [vault, ...recent] : recent;

  return (
    <main className="lockscreen">
      <div className="bigdial"><Dial size={260} value={busy ? undefined : 1} /></div>
      <section>
        <h1>{vault ? vault.name : "PassGestor"}</h1>
        {!vault && (
          <>
            <p>Tus contraseñas, claves de API y notas, cifradas en un archivo que solo está en este equipo.</p>
            <Problem text={error} />
            <div className="actions start">
              <button type="button" className="primary" onClick={createNew}>Crear bóveda</button>
              <button type="button" onClick={openOther}>Abrir bóveda</button>
            </div>
          </>
        )}
        {vault && (
          <form key={mode + vault.ref} onSubmit={submit}>
            {mode === "unlock" && (
              <>
                {status.lockReason && REASONS[status.lockReason] && !error && !done && <p>{REASONS[status.lockReason]}</p>}
                {done && <p role="status">{done}</p>}
                {hello?.enabled && hello.available && (hello.expired
                  ? <p>Hoy toca escribir la contraseña maestra. Después podrás volver a usar Windows Hello.</p>
                  : <button type="button" className="hello" disabled={busy} onClick={() => void withHello(vault.ref)}><Icon name="hello" />Desbloquear con Windows Hello</button>)}
                <Input label="Contraseña maestra" name="password" type="password" required autoFocus />
              </>
            )}
            {mode === "create" && (
              <>
                <NewPassword />
                <Check name="recovery" defaultChecked label="Crear también una clave de recuperación" />
              </>
            )}
            {mode === "recover" && (
              <>
                <p>La clave que uses dejará de servir y recibirás otra.</p>
                <Input label="Clave de recuperación" name="key" required autoFocus className="mono" placeholder="XXXX-XXXX-XXXX-…" />
                <NewPassword label="Nueva contraseña maestra" />
              </>
            )}
            {mode === "restore" && (backups.length === 0 ? <p>No hay copias junto a esta bóveda.</p> : (
              <>
                <div className="field">
                  <label htmlFor="backup">Copia de seguridad</label>
                  <select id="backup" name="backup">
                    {backups.map((b) => <option key={b.id} value={b.id}>{formatDateTime(b.id)}</option>)}
                  </select>
                </div>
                <Input label="Contraseña maestra de esa copia" name="password" type="password" required />
                <p className="hint">La versión actual se conserva como otra copia.</p>
              </>
            ))}
            <Problem text={error} />
            <div className="actions start">
              {(mode !== "restore" || backups.length > 0) && (
                <button className="primary" disabled={busy}>
                  {busy ? "Un momento…" : { unlock: "Desbloquear", create: "Crear bóveda", recover: "Recuperar bóveda", restore: "Restaurar copia" }[mode]}
                </button>
              )}
              {mode !== "unlock" && <button type="button" onClick={() => { change("unlock"); if (mode === "create") setVault(recent[0] ?? null); }}>Cancelar</button>}
            </div>
          </form>
        )}
        {vault && mode === "unlock" && (
          <nav className="links" aria-label="Otras opciones">
            {listed.filter((r) => r.ref !== vault.ref).map((r) => (
              <button key={r.ref} type="button" onClick={() => { setVault(r); change("unlock"); }}>Cambiar a «{r.name}»</button>
            ))}
            <button type="button" onClick={openOther}>Abrir otra bóveda</button>
            <button type="button" onClick={createNew}>Crear bóveda nueva</button>
            <button type="button" onClick={() => change("recover")}>He olvidado la contraseña</button>
            <button type="button" onClick={showBackups}>Restaurar una copia de seguridad</button>
            {recent.some((r) => r.ref === vault.ref) && <button type="button" onClick={forget}>Quitar de esta lista</button>}
          </nav>
        )}
      </section>
      {key && <RecoveryKey value={key} copied={copied} onDone={() => { setKey(null); onOpen(false); }} />}
    </main>
  );
}
