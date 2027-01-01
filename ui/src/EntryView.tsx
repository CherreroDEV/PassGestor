import { type ReactNode, useCallback, useEffect, useState } from "react";
import { AssignDialog, Dot } from "./Groups";
import { api, type Detail, type Field, type Group, message, type Past } from "./ipc";
import { Dial, Dialog, Icon, Problem, SecretText, useAction } from "./ui";
import { environmentName, expiry, formatDate, nowSecs } from "./util";
import type { Shared } from "./Vault";

/** Un valor revelado se oculta solo pasado este tiempo. */
const REVEAL_MS = 30_000;

type Actions = Shared & { id: string };

export function EntryView(props: Shared & { detail: Detail; groups: Group[]; onEdit: () => void; onDeleted: () => void; onGrouped: () => void }) {
  const { detail: d, notify, copied } = props;
  const [asking, setAsking] = useState(false);
  const [assigning, setAssigning] = useState(false);
  const mine = props.groups.filter((g) => d.groups.includes(g.id));
  const { busy, error, run } = useAction();
  const actions = { id: d.id, notify, copied };
  return (
    <article className="entry">
      <header>
        <h1>{d.title}</h1>
        <button type="button" onClick={props.onEdit}>Editar</button>
        <button type="button" onClick={() => setAsking(true)}>Eliminar</button>
      </header>
      <dl>
        {d.data.type === "login" && (
          <>
            {d.data.username && <Plain label="Usuario" text={d.data.username} field={{ name: "username" }} {...actions} />}
            {d.data.hasPassword && (
              <Hidden label="Contraseña" field={{ name: "password" }} {...actions}
                note={`Cambiada el ${formatDate(d.data.passwordChangedAt)}${d.data.entropyBits ? `, ${Math.round(d.data.entropyBits)} bits de entropía` : ""}`} />
            )}
            {d.data.hasTotp && <Totp {...actions} />}
            {d.data.urls.map((u) => <Plain key={u} label="Sitio web" text={u} {...actions} />)}
          </>
        )}
        {d.data.type === "api_key" && (
          <>
            {d.data.provider && <Plain label="Proveedor" text={d.data.provider} {...actions} />}
            <Row label="Entorno"><span className={`badge ${d.data.environment === "prod" ? "prod" : ""}`}>{environmentName(d.data.environment)}</span></Row>
            {d.data.expiresAt !== null && <Row label="Caducidad"><span className={`due ${expiry(d.data.expiresAt, nowSecs()).state}`}>{expiry(d.data.expiresAt, nowSecs()).text}</span></Row>}
            {d.data.keyId && <Plain label="Identificador público" text={d.data.keyId} field={{ name: "key_id" }} {...actions} />}
            {d.data.hasSecret && (
              <Hidden label="Secreto o token" field={{ name: "secret" }} {...actions} note={`Cambiado el ${formatDate(d.data.secretChangedAt)}`} />
            )}
            {d.data.variable && (
              <Row label="Variable de entorno">
                <span className="value mono">{d.data.variable}</span>
                {d.data.hasSecret && <CopyButton field={{ name: "env_line" }} text="Copiar VARIABLE=secreto" {...actions} />}
              </Row>
            )}
            {d.data.hasRefreshToken && <Hidden label="Token secundario" field={{ name: "refresh_token" }} {...actions} />}
            {d.data.scopes.length > 0 && <Row label="Permisos"><Tags items={d.data.scopes} /></Row>}
          </>
        )}
        {d.data.type === "secure_note" && d.data.hasContent && (
          <Hidden label="Contenido" multiline field={{ name: "content" }} {...actions} note={`${d.data.lines} ${d.data.lines === 1 ? "línea" : "líneas"}`} />
        )}
        {d.custom.map((c) => c.hidden
          ? <Hidden key={c.id} label={c.label || "Campo"} field={{ name: "custom", id: c.id }} {...actions} />
          : <Plain key={c.id} label={c.label || "Campo"} text={c.value ?? ""} field={{ name: "custom", id: c.id }} {...actions} />)}
        {d.hasNotes && <Hidden label="Notas" multiline field={{ name: "notes" }} {...actions} />}
        <Row label="Grupos">
          <div className="value">
            {mine.length === 0 ? <span className="none">Ninguno</span> : <ul className="tags">{mine.map((g) => <li key={g.id}><Dot color={g.color} />{g.name}</li>)}</ul>}
          </div>
          <button type="button" className="quiet" onClick={() => setAssigning(true)}>Organizar</button>
        </Row>
        {d.category && <Row label="Categoría">{d.category}</Row>}
        {d.tags.length > 0 && <Row label="Etiquetas"><Tags items={d.tags} /></Row>}
      </dl>
      {d.data.type !== "secure_note" && <History items={d.data.history} title={d.data.type === "login" ? "Contraseñas anteriores" : "Rotaciones"} {...actions} />}
      <footer>Creada el {formatDate(d.createdAt)}. Modificada el {formatDate(d.modifiedAt)}.</footer>
      {assigning && (
        <AssignDialog id={d.id} title={d.title} groups={props.groups} current={d.groups} onClose={() => setAssigning(false)} onSaved={() => { setAssigning(false); props.onGrouped(); }} />
      )}
      {asking && (
        <Dialog title={`¿Eliminar «${d.title}»?`} onClose={() => setAsking(false)}>
          <p>Se borrará con su historial. Solo podrás recuperarla restaurando una copia de seguridad.</p>
          <Problem text={error} />
          <div className="actions">
            <button type="button" onClick={() => setAsking(false)}>Cancelar</button>
            <button type="button" className="danger" disabled={busy} onClick={() => run(async () => { await api.remove(d.id); props.onDeleted(); })}>Eliminar</button>
          </div>
        </Dialog>
      )}
    </article>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return <div className="row"><dt>{label}</dt><dd>{children}</dd></div>;
}

const Tags = ({ items }: { items: string[] }) => <ul className="tags">{items.map((t) => <li key={t}>{t}</li>)}</ul>;

function CopyButton({ id, field, notify, copied, text }: Actions & { field: Field | null; text?: string }) {
  const copy = () => api.copy(id, field).then(copied, (e) => notify(message(e)));
  return text
    ? <button type="button" className="quiet" onClick={copy}>{text}</button>
    : <button type="button" className="square quiet" aria-label="Copiar" title="Copiar" onClick={copy}><Icon name="copy" /></button>;
}

function Plain({ label, text, field, ...actions }: Actions & { label: string; text: string; field?: Field }) {
  const copyText = () => api.copyText(text).then(actions.copied, (e) => actions.notify(message(e)));
  return (
    <Row label={label}>
      <span className="value">{text}</span>
      {field
        ? <CopyButton field={field} {...actions} />
        : <button type="button" className="square quiet" aria-label="Copiar" title="Copiar" onClick={copyText}><Icon name="copy" /></button>}
    </Row>
  );
}

function Hidden(props: Actions & { label: string; field: Field; note?: string; multiline?: boolean }) {
  const { label, field, note, multiline, ...actions } = props;
  const [value, setValue] = useState<string | null>(null);
  useEffect(() => {
    if (value === null) return;
    const timer = setTimeout(() => setValue(null), REVEAL_MS);
    return () => clearTimeout(timer);
  }, [value]);
  const toggle = () => value === null
    ? api.reveal(actions.id, field).then(setValue, (e) => actions.notify(message(e)))
    : setValue(null);
  return (
    <Row label={label}>
      <div className={multiline && value !== null ? "value block" : "value"}>
        {value === null ? <span className="dots" aria-label="Oculto">••••••••••••</span> : multiline ? <pre>{value}</pre> : <SecretText text={value} />}
        {note && <small>{note}</small>}
      </div>
      <button type="button" className="square quiet" aria-label={value === null ? `Mostrar ${label}` : `Ocultar ${label}`} title={value === null ? "Mostrar" : "Ocultar"} onClick={toggle}><Icon name={value === null ? "eye" : "hide"} /></button>
      <CopyButton field={field} {...actions} />
    </Row>
  );
}

function Totp(actions: Actions) {
  const [code, setCode] = useState<{ code: string; remaining: number; period: number } | null>(null);
  const load = useCallback(() => void api.totp(actions.id).then(setCode, () => setCode(null)), [actions.id]);
  useEffect(() => {
    load();
    const timer = setInterval(load, 1000);
    return () => clearInterval(timer);
  }, [load]);
  if (!code) return null;
  const half = Math.ceil(code.code.length / 2);
  return (
    <Row label="Código 2FA">
      <span className="value totp"><span className="digits">{code.code.slice(0, half)} {code.code.slice(half)}</span><Dial value={code.remaining / code.period} size={26} /><small>{code.remaining} s</small></span>
      <CopyButton field={null} {...actions} />
    </Row>
  );
}

function History({ items, title, ...actions }: Actions & { items: Past[]; title: string }) {
  if (items.length === 0) return null;
  return (
    <details>
      <summary>{title} ({items.length})</summary>
      <dl>
        {items.map((h, index) => (
          <div key={`${h.replacedAt}-${index}`}>
            <Hidden label={formatDate(h.replacedAt)} field={{ name: "history", index }} note={h.keyId || undefined} {...actions} />
            {h.hasRefreshToken && <Hidden label="Token secundario" field={{ name: "history_refresh_token", index }} {...actions} />}
          </div>
        ))}
      </dl>
    </details>
  );
}
