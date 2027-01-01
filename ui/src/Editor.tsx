import { type FormEvent, useEffect, useRef, useState } from "react";
import { Generator } from "./Generator";
import { GroupPicker } from "./Groups";
import { api, type Detail, type Environment, type Field, type Group, type Kind, type Patch } from "./ipc";
import { Check, Dialog, Input, Problem, TextArea, useAction } from "./ui";
import { dateToExpiry, expiryToDate, splitList } from "./util";

// El formulario no es controlado: los secretos viven solo en sus campos y
// desaparecen con ellos, sin copias en el estado de React.
type Control = HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement;
interface Row { key: string; id: string | null; label: string; hidden: boolean; value: string | null }

export function Editor(props: { kind: Kind; detail: Detail | null; groups: Group[]; initialGroup?: string; onCancel: () => void; onSaved: (id: string) => void }) {
  const { kind, detail } = props;
  const form = useRef<HTMLFormElement>(null);
  const [rows, setRows] = useState<Row[]>(() => (detail?.custom ?? []).map((c) => ({ key: c.id, ...c })));
  const [groups, setGroups] = useState<string[]>(detail?.groups ?? (props.initialGroup ? [props.initialGroup] : []));
  const [generating, setGenerating] = useState(false);
  const { busy, error, run } = useAction();
  const data = detail?.data;
  const login = data?.type === "login" ? data : null;
  const key = data?.type === "api_key" ? data : null;
  const note = data?.type === "secure_note" ? data : null;
  const custom = key && typeof key.environment === "object" ? key.environment.custom : "";
  const [environment, setEnvironment] = useState(key ? (typeof key.environment === "object" ? "custom" : key.environment) : "dev");

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => {
      const el = (name: string) => form.current!.elements.namedItem(name) as Control;
      const text = (name: string) => el(name).value;
      // Un secreto sin tocar se envía como `null`, que significa conservarlo.
      const secret = (name: string) => (detail && el(name).dataset.dirty === undefined ? null : text(name));
      const checked = (name: string) => (el(name) as HTMLInputElement).checked;
      const body = (): Patch["data"] => {
        if (kind === "login") return { login: { username: text("username"), password: secret("password"), urls: splitList(text("urls")), totp: secret("totp") } };
        if (kind === "secure_note") return { secure_note: { content: secret("content") } };
        const env: Environment = environment === "custom" ? { custom: text("custom-environment").trim() } : (environment as "dev" | "staging" | "prod");
        return {
          api_key: {
            provider: text("provider"), environment: env, variable: text("variable"), keyId: text("keyId"),
            secret: secret("secret"), refreshToken: secret("refreshToken"), scopes: splitList(text("scopes")), expiresAt: dateToExpiry(text("expiresAt")),
          },
        };
      };
      props.onSaved(await api.save(detail?.id ?? null, {
        title: text("title"), category: text("category"), tags: splitList(text("tags")), favorite: checked("favorite"), notes: secret("notes"),
        custom: rows.map((r) => ({
          id: r.id, label: text(`label-${r.key}`), hidden: checked(`hidden-${r.key}`),
          value: r.id && el(`value-${r.key}`).dataset.dirty === undefined ? null : text(`value-${r.key}`),
        })),
        groups,
        data: body(),
      }));
    });
  };

  const usePassword = (value: string) => {
    const input = form.current!.elements.namedItem("password") as HTMLInputElement;
    input.value = value;
    input.dataset.dirty = "";
    setGenerating(false);
  };

  return (
    <form ref={form} className="editor" onSubmit={submit} onInput={(e) => { (e.target as HTMLElement).dataset.dirty = ""; }}>
      <h1>{detail ? `Editar «${detail.title}»` : { login: "Nueva contraseña", api_key: "Nueva clave de API", secure_note: "Nueva nota segura" }[kind]}</h1>
      <Input label="Título" name="title" required autoFocus defaultValue={detail?.title} />

      {kind === "login" && (
        <>
          <Input label="Usuario o correo" name="username" defaultValue={login?.username} />
          <div className="beside">
            <SecretInput label="Contraseña" name="password" exists={login?.hasPassword} />
            <button type="button" onClick={() => setGenerating(true)}>Generar</button>
          </div>
          <TextArea label="Sitios web" name="urls" rows={2} defaultValue={login?.urls.join("\n")} hint="Uno por línea. PassGestor nunca los abre." />
          <SecretInput label="Secreto 2FA" name="totp" exists={login?.hasTotp} hint="Pega la clave en Base32 o el enlace otpauth://" />
        </>
      )}

      {kind === "api_key" && (
        <>
          <Input label="Proveedor o servicio" name="provider" defaultValue={key?.provider} />
          <div className="columns">
            <div className="field">
              <label htmlFor="environment">Entorno</label>
              <select id="environment" name="environment" value={environment} onChange={(e) => setEnvironment(e.target.value)}>
                <option value="dev">dev</option><option value="staging">staging</option><option value="prod">prod</option><option value="custom">Personalizado</option>
              </select>
            </div>
            {environment === "custom" && <Input label="Nombre del entorno" name="custom-environment" required maxLength={64} defaultValue={custom} />}
            <Input label="Caduca el" name="expiresAt" type="date" max="9999-12-30" defaultValue={expiryToDate(key?.expiresAt ?? null)} />
          </div>
          <Input label="Identificador público" name="keyId" className="mono" defaultValue={key?.keyId} hint="Client ID, Key ID u otro dato no secreto" />
          <SecretInput label="Secreto o token" name="secret" exists={key?.hasSecret} />
          <Input label="Variable de entorno" name="variable" className="mono" defaultValue={key?.variable} placeholder="OPENAI_API_KEY" pattern="[A-Za-z_][A-Za-z0-9_]*" title="Letras, números y guion bajo, sin empezar por número" />
          <SecretInput label="Token secundario o de refresco" name="refreshToken" exists={key?.hasRefreshToken} />
          <TextArea label="Permisos" name="scopes" rows={2} defaultValue={key?.scopes.join("\n")} hint="Uno por línea o separados por comas" />
        </>
      )}

      {kind === "secure_note" && <SecretArea label="Contenido" name="content" rows={12} id={detail?.id} field={{ name: "content" }} exists={note?.hasContent} />}

      <div className="columns">
        <Input label="Categoría" name="category" defaultValue={detail?.category} />
        <Input label="Etiquetas" name="tags" defaultValue={detail?.tags.join(", ")} hint="Separadas por comas" />
      </div>
      <SecretArea label="Notas" name="notes" rows={4} id={detail?.id} field={{ name: "notes" }} exists={detail?.hasNotes} />

      <fieldset>
        <legend>Grupos</legend>
        <GroupPicker groups={props.groups} selected={groups} onChange={setGroups} />
      </fieldset>

      <fieldset>
        <legend>Campos personalizados</legend>
        {rows.map((r) => (
          <div className="customrow" key={r.key}>
            <Input label="Nombre" name={`label-${r.key}`} defaultValue={r.label} />
            <Input label="Valor" name={`value-${r.key}`} defaultValue={r.value ?? ""} placeholder={r.id && r.hidden ? "Sin cambios" : ""} className="mono" />
            <Check label="Oculto" name={`hidden-${r.key}`} defaultChecked={r.hidden} />
            <button type="button" className="quiet" onClick={() => setRows(rows.filter((x) => x !== r))}>Quitar</button>
          </div>
        ))}
        <button type="button" className="quiet" onClick={() => setRows([...rows, { key: crypto.randomUUID(), id: null, label: "", hidden: true, value: null }])}>Añadir campo</button>
      </fieldset>
      <Check label="Favorita" name="favorite" defaultChecked={detail?.favorite} />

      <Problem text={error} />
      <div className="actions sticky">
        <button type="button" onClick={props.onCancel}>Cancelar</button>
        <button className="primary" disabled={busy}>{busy ? "Guardando…" : "Guardar"}</button>
      </div>
      {generating && <Dialog title="Generar contraseña" onClose={() => setGenerating(false)}><Generator onUse={usePassword} onCancel={() => setGenerating(false)} /></Dialog>}
    </form>
  );
}

function SecretInput({ label, name, exists, hint }: { label: string; name: string; exists?: boolean; hint?: string }) {
  const [visible, setVisible] = useState(false);
  return (
    <div className="beside">
      <Input label={label} name={name} type={visible ? "text" : "password"} className="mono" placeholder={exists ? "Sin cambios" : ""}
        hint={exists ? "Déjalo vacío para conservar el actual. Para quitarlo, escribe algo y bórralo." : hint} />
      <button type="button" aria-label={`${visible ? "Ocultar" : "Mostrar"} ${label}`} onClick={() => setVisible(!visible)}>{visible ? "Ocultar" : "Mostrar"}</button>
    </div>
  );
}

/** Texto largo: se carga al editar, porque hay que verlo para modificarlo. */
function SecretArea({ id, field, exists, name, ...props }: { label: string; name: string; rows: number; id?: string; field: Field; exists?: boolean }) {
  const [ready, setReady] = useState(!exists);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (ready || !id) return;
    void api.reveal(id, field).then((text) => {
      const area = box.current?.querySelector("textarea");
      if (area) area.value = text;
      setReady(true);
    });
  }, [id, ready, field]);
  return <div ref={box}><TextArea name={name} className="mono" readOnly={!ready} {...props} /></div>;
}
