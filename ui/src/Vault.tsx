import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { About } from "./About";
import { EntryView } from "./EntryView";
import { Editor } from "./Editor";
import { Generator } from "./Generator";
import { DeleteGroup, Dot, GroupDialog } from "./Groups";
import { Health } from "./Health";
import { api, type Detail, type Filter, type Group, type Kind, message, type Overview, type Status, type Summary } from "./ipc";
import { Settings } from "./Settings";
import { Dialog, Icon, type IconName } from "./ui";
import { expiry, move, nowSecs } from "./util";

type Fixed = "all" | "star" | Kind | "dice" | "health" | "settings" | "info";
type Section = Fixed | "ungrouped" | `group:${string}` | `email:${string}`;
type Pane = { mode: "empty" } | { mode: "view"; detail: Detail } | { mode: "edit"; kind: Kind; detail: Detail | null };

const LISTS: [Fixed, string][] = [
  ["all", "Todo"], ["star", "Favoritas"], ["login", "Contraseñas"], ["api_key", "Claves de API"], ["secure_note", "Notas seguras"],
];
const TOOLS: [Fixed, string][] = [["dice", "Generador"], ["health", "Salud"], ["settings", "Ajustes"], ["info", "Acerca de"]];
const isList = (s: Section) => !TOOLS.some(([id]) => id === s);
const isKind = (s: Section): s is Kind => s === "login" || s === "api_key" || s === "secure_note";
const after = (s: Section, prefix: string) => (s.startsWith(prefix) ? s.slice(prefix.length) : undefined);
const EMPTY: Overview = { groups: [], ungrouped: 0, emails: [], environments: [] };
export const KINDS: Record<Kind, string> = { login: "Contraseña", api_key: "Clave de API o token", secure_note: "Nota segura" };

export interface Shared { notify: (text: string) => void; copied: (seconds: number) => void }

export function Vault(props: Shared & { status: Status; refresh: () => Promise<void>; older: boolean }) {
  const { status, refresh, notify, copied } = props;
  const [section, setSection] = useState<Section>("all");
  const [text, setText] = useState("");
  const [kind, setKind] = useState<Kind | "">("");
  const [environment, setEnvironment] = useState("");
  const [items, setItems] = useState<Summary[]>([]);
  const [overview, setOverview] = useState<Overview>(EMPTY);
  const [editing, setEditing] = useState<Group | "new" | null>(null);
  const [deleting, setDeleting] = useState<Group | null>(null);
  const [pane, setPane] = useState<Pane>({ mode: "empty" });
  const [choosing, setChoosing] = useState(false);
  const [leaving, setLeaving] = useState<(() => void) | null>(null);
  const [older, setOlder] = useState(props.older);
  const search = useRef<HTMLInputElement>(null);

  const groupId = after(section, "group:");
  const group = overview.groups.find((g) => g.id === groupId);
  const load = useCallback(async () => {
    const filter: Filter = {
      kind: isKind(section) ? section : kind || undefined,
      environment: environment || undefined,
      favorites: section === "star",
      ungrouped: section === "ungrouped",
      group: after(section, "group:"),
      email: after(section, "email:"),
    };
    const [found, all] = await Promise.all([api.query(text, filter), api.overview()]);
    setItems(found);
    setOverview(all);
  }, [section, text, kind, environment]);
  useEffect(() => { void load().catch(() => {}); }, [load]);

  /** Pide confirmación antes de abandonar una edición. */
  const leave = (next: () => void) => (pane.mode === "edit" ? setLeaving(() => next) : next());
  const show = async (id: string) => {
    try {
      setPane({ mode: "view", detail: await api.get(id) });
    } catch (e) {
      notify(message(e));
    }
  };
  const go = (s: Section) => leave(() => { setSection(s); setKind(""); setEnvironment(""); setPane({ mode: "empty" }); });
  const openFromTool = (id: string) => { setText(""); setKind(""); setEnvironment(""); setSection("all"); void show(id); };
  const start = (kind: Kind) => { setChoosing(false); if (!isList(section)) setSection("all"); setPane({ mode: "edit", kind, detail: null }); };

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!e.ctrlKey || e.altKey) return;
      const key = e.key.toLowerCase();
      const actions: Record<string, () => void> = {
        l: () => void api.lock(),
        f: () => { if (!isList(section)) go("all"); setTimeout(() => search.current?.select()); },
        n: () => leave(() => setChoosing(true)),
        g: () => go("dice"),
      };
      const action = actions[key];
      if (action && !e.shiftKey) { e.preventDefault(); action(); }
      if (e.shiftKey && key === "c" && pane.mode === "view" && pane.detail.data.type !== "secure_note") {
        e.preventDefault();
        const name = pane.detail.data.type === "login" ? "password" : "secret";
        api.copy(pane.detail.id, { name }).then(copied, (err) => notify(message(err)));
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  const reorder = async (step: -1 | 1) => {
    const order = move(overview.groups.map((g) => g.id), overview.groups.findIndex((g) => g.id === groupId), step);
    if (!order) return;
    try {
      await api.reorderGroups(order);
      await load();
    } catch (e) {
      notify(message(e));
    }
  };
  const counted = (id: Section, label: string, count: number, mark: ReactNode) => (
    <button key={id} type="button" className="counted" aria-current={section === id ? "page" : undefined} title={label} onClick={() => go(id)}>
      {mark}<span className="label">{label}</span><span className="count">{count}</span>
    </button>
  );
  const link = ([id, label]: [Fixed, string]) => (
    <button key={id} type="button" aria-current={section === id ? "page" : undefined} onClick={() => go(id)}>
      <Icon name={id as IconName} />{label}
    </button>
  );
  const selected = pane.mode === "view" || pane.mode === "edit" ? pane.detail?.id : undefined;

  return (
    <div className="vault">
      <nav className="rail" aria-label="Secciones">
        <p className="vaultname" title={status.vaultName ?? ""}>{status.vaultName}</p>
        {LISTS.map(link)}
        <details open>
          <summary>Grupos</summary>
          {overview.groups.map((g) => counted(`group:${g.id}`, g.name, g.count, <Dot color={g.color} />))}
          {counted("ungrouped", "Sin grupo", overview.ungrouped, <Dot color="none" />)}
          <button type="button" className="add" onClick={() => leave(() => setEditing("new"))}><Icon name="plus" />Nuevo grupo</button>
        </details>
        {overview.emails.length > 0 && (
          <details>
            <summary>Por correo</summary>
            {overview.emails.map((e) => counted(`email:${e.email}`, e.email, e.count, <Icon name="mail" />))}
          </details>
        )}
        <hr />
        {TOOLS.map(link)}
        <button type="button" className="locknow" onClick={() => void api.lock()} title="Ctrl+L"><Icon name="lock" />Bloquear</button>
      </nav>

      {isList(section) ? (
        <>
          <section className="list" aria-label="Entradas">
            <div className="searchbar">
              <input ref={search} type="search" value={text} onChange={(e) => setText(e.target.value)} placeholder="Buscar" aria-label="Buscar" title="Ctrl+F" autoComplete="off" spellCheck={false} />
              <button type="button" className="primary square" aria-label="Nueva entrada" title="Nueva entrada (Ctrl+N)" onClick={() => leave(() => setChoosing(true))}><Icon name="plus" /></button>
            </div>
            <div className="filters">
              {!isKind(section) && (
                <select value={kind} aria-label="Filtrar por tipo" name="filter-kind" onChange={(e) => setKind(e.target.value as Kind | "")}>
                  <option value="">Tipo: todos</option><option value="login">Contraseñas</option><option value="api_key">Claves de API</option><option value="secure_note">Notas</option>
                </select>
              )}
              {section !== "login" && section !== "secure_note" && overview.environments.length > 0 && (
                <select value={environment} aria-label="Filtrar por entorno" name="filter-environment" onChange={(e) => setEnvironment(e.target.value)}>
                  <option value="">Entorno: todos</option>{overview.environments.map((n) => <option key={n}>{n}</option>)}
                </select>
              )}
            </div>
            {group && (
              <header className="grouphead">
                <h2><Dot color={group.color} />{group.name}</h2>
                {group.description && <p>{group.description}</p>}
                <div>
                  <button type="button" className="square quiet" aria-label="Subir grupo" title="Subir" disabled={overview.groups[0]?.id === group.id} onClick={() => void reorder(-1)}><Icon name="up" /></button>
                  <button type="button" className="square quiet" aria-label="Bajar grupo" title="Bajar" disabled={overview.groups.at(-1)?.id === group.id} onClick={() => void reorder(1)}><Icon name="down" /></button>
                  <button type="button" className="square quiet" aria-label="Editar grupo" title="Editar grupo" onClick={() => setEditing(group)}><Icon name="edit" /></button>
                  <button type="button" className="quiet" onClick={() => setDeleting(group)}>Eliminar grupo</button>
                </div>
              </header>
            )}
            <ul>
              {items.map((i) => (
                <li key={i.id}>
                  <button type="button" aria-current={selected === i.id ? "true" : undefined} onClick={() => leave(() => void show(i.id))}>
                    <Icon name={i.kind} />
                    <span className="names"><strong>{i.title}</strong><small>{i.subtitle || KINDS[i.kind]}</small></span>
                    <Badge item={i} />
                  </button>
                </li>
              ))}
            </ul>
            {items.length === 0 && <p className="empty">{text || kind || environment ? "Nada coincide con la búsqueda y los filtros." : group ? "Este grupo está vacío. Crea aquí una entrada con +, o añade una existente con «Organizar»." : section === "ungrouped" ? "Todas las entradas están en algún grupo." : section === "star" ? "Marca una entrada como favorita para tenerla aquí." : "Todavía no hay entradas. Crea la primera con el botón +."}</p>}
          </section>
          <section className="pane" aria-label="Detalle">
            {older && (
              <div className="notice" role="alert">
                <p>Esta bóveda es más antigua que la última que abriste aquí. Si no has restaurado una copia, alguien puede haber cambiado el archivo.</p>
                <button type="button" onClick={() => setOlder(false)}>Entendido</button>
              </div>
            )}
            {pane.mode === "empty" && !older && <p className="empty">{items.length ? "Elige una entrada para ver sus datos." : ""}</p>}
            {pane.mode === "view" && (
              <EntryView
                key={pane.detail.id + pane.detail.modifiedAt}
                detail={pane.detail}
                groups={overview.groups}
                onGrouped={() => { void load(); void show(pane.detail.id); }}
                notify={notify}
                copied={copied}
                onEdit={() => setPane({ mode: "edit", kind: pane.detail.data.type, detail: pane.detail })}
                onDeleted={() => { setPane({ mode: "empty" }); notify("Entrada eliminada."); void load(); }}
              />
            )}
            {pane.mode === "edit" && (
              <Editor
                key={pane.detail?.id ?? pane.kind}
                kind={pane.kind}
                detail={pane.detail}
                groups={overview.groups}
                initialGroup={groupId}
                onCancel={() => setPane(pane.detail ? { mode: "view", detail: pane.detail } : { mode: "empty" })}
                onSaved={(id) => { notify("Entrada guardada."); void load(); void show(id); }}
              />
            )}
          </section>
        </>
      ) : (
        <section className="tool">
          {section === "dice" && <Generator copied={copied} />}
          {section === "health" && <Health open={openFromTool} />}
          {section === "settings" && <Settings status={status} refresh={refresh} notify={notify} copied={copied} />}
          {section === "info" && <About version={status.version} portable={status.portable} />}
        </section>
      )}

      {choosing && (
        <Dialog title="Nueva entrada" onClose={() => setChoosing(false)}>
          <div className="kinds">
            {(Object.keys(KINDS) as Kind[]).map((k) => <button key={k} type="button" onClick={() => start(k)}><Icon name={k} />{KINDS[k]}</button>)}
          </div>
          <div className="actions"><button type="button" onClick={() => setChoosing(false)}>Cancelar</button></div>
        </Dialog>
      )}
      {editing && (
        <GroupDialog
          group={editing === "new" ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={(id) => { const created = editing === "new"; setEditing(null); if (created) go(`group:${id}`); else void load(); }}
        />
      )}
      {deleting && (
        <DeleteGroup
          group={deleting}
          onClose={() => setDeleting(null)}
          onDeleted={() => { setDeleting(null); setPane({ mode: "empty" }); setSection("all"); notify("Grupo eliminado. Sus entradas siguen en la bóveda."); }}
        />
      )}
      {leaving && (
        <Dialog title="¿Descartar los cambios?" onClose={() => setLeaving(null)}>
          <p>Estás editando una entrada y aún no la has guardado.</p>
          <div className="actions">
            <button type="button" onClick={() => setLeaving(null)}>Seguir editando</button>
            <button type="button" className="danger" onClick={() => { const next = leaving; setLeaving(null); setPane({ mode: "empty" }); next(); }}>Descartar cambios</button>
          </div>
        </Dialog>
      )}
    </div>
  );
}

function Badge({ item }: { item: Summary }) {
  const due = item.expiresAt === null ? null : expiry(item.expiresAt, nowSecs());
  if (due && due.state !== "ok") return <span className={`badge ${due.state}`} title={due.text}>{due.state === "expired" ? "Caducada" : "Caduca pronto"}</span>;
  if (item.environment) return <span className={`badge ${item.environment === "prod" ? "prod" : ""}`}>{item.environment}</span>;
  if (item.hasTotp) return <span className="badge">2FA</span>;
  return null;
}
