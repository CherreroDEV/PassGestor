import { type FormEvent, useState } from "react";
import { api, COLORS, type Group, type GroupColor } from "./ipc";
import { Dialog, Input, Problem, useAction } from "./ui";

const COLOR_NAMES: Record<GroupColor, string> = {
  none: "Sin color", red: "Rojo", orange: "Naranja", green: "Verde", teal: "Turquesa", blue: "Azul", purple: "Morado", pink: "Rosa",
};

export const Dot = ({ color }: { color: GroupColor }) => <span className={`dot ${color}`} aria-hidden="true" />;

/** Crear un grupo o cambiar su nombre, descripción y color. */
export function GroupDialog({ group, onClose, onSaved }: { group: Group | null; onClose: () => void; onSaved: (id: string) => void }) {
  const [color, setColor] = useState<GroupColor>(group?.color ?? "none");
  const { busy, error, run } = useAction();
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    void run(async () => onSaved(await api.saveGroup(group?.id ?? null, String(data.get("group-name")), String(data.get("group-description")), color)));
  };
  return (
    <Dialog title={group ? "Editar grupo" : "Nuevo grupo"} onClose={onClose}>
      <form onSubmit={submit}>
        <Input label="Nombre" name="group-name" required maxLength={100} autoFocus defaultValue={group?.name} />
        <Input label="Descripción" name="group-description" maxLength={300} defaultValue={group?.description} />
        <div className="field" role="radiogroup" aria-label="Color">
          <span>Color</span>
          <div className="swatches">
            {COLORS.map((c) => (
              <button key={c} type="button" role="radio" aria-checked={c === color} aria-label={COLOR_NAMES[c]} title={COLOR_NAMES[c]} onClick={() => setColor(c)}><Dot color={c} /></button>
            ))}
          </div>
        </div>
        <Problem text={error} />
        <div className="actions">
          <button type="button" onClick={onClose}>Cancelar</button>
          <button className="primary" disabled={busy}>{group ? "Guardar grupo" : "Crear grupo"}</button>
        </div>
      </form>
    </Dialog>
  );
}

export function DeleteGroup({ group, onClose, onDeleted }: { group: Group; onClose: () => void; onDeleted: () => void }) {
  const { busy, error, run } = useAction();
  return (
    <Dialog title={`¿Eliminar el grupo «${group.name}»?`} onClose={onClose}>
      <p>{group.count === 0 ? "Está vacío." : "Sus entradas no se borran: solo dejan de estar en este grupo."}</p>
      <Problem text={error} />
      <div className="actions">
        <button type="button" onClick={onClose}>Cancelar</button>
        <button type="button" className="danger" disabled={busy} onClick={() => run(async () => { await api.removeGroup(group.id); onDeleted(); })}>Eliminar grupo</button>
      </div>
    </Dialog>
  );
}

/** Casillas para elegir varios grupos. */
export function GroupPicker({ groups, selected, onChange }: { groups: Group[]; selected: string[]; onChange: (ids: string[]) => void }) {
  if (groups.length === 0) return <p className="hint">Todavía no hay grupos. Crea el primero desde la barra lateral.</p>;
  return (
    <div className="picker">
      {groups.map((g) => (
        <label key={g.id} className="check">
          <input type="checkbox" checked={selected.includes(g.id)} onChange={(e) => onChange(e.target.checked ? [...selected, g.id] : selected.filter((id) => id !== g.id))} />
          <Dot color={g.color} /><span>{g.name}</span>
        </label>
      ))}
    </div>
  );
}

/** Cambia los grupos de una entrada sin abrir su formulario de edición. */
export function AssignDialog(props: { id: string; title: string; groups: Group[]; current: string[]; onClose: () => void; onSaved: () => void }) {
  const [selected, setSelected] = useState(props.current);
  const { busy, error, run } = useAction();
  return (
    <Dialog title={`Grupos de «${props.title}»`} onClose={props.onClose}>
      <p>Puede estar en varios a la vez sin duplicarse.</p>
      <GroupPicker groups={props.groups} selected={selected} onChange={setSelected} />
      <Problem text={error} />
      <div className="actions">
        <button type="button" onClick={props.onClose}>Cancelar</button>
        <button type="button" className="primary" disabled={busy || props.groups.length === 0} onClick={() => run(async () => { await api.setGroups(props.id, selected); props.onSaved(); })}>Guardar grupos</button>
      </div>
    </Dialog>
  );
}
