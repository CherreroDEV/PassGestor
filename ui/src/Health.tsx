import { useEffect, useState } from "react";
import { api, type Report, type Summary } from "./ipc";
import { Problem, useAction } from "./ui";
import { expiry, nowSecs } from "./util";

const MAX_AGE_DAYS = 365;

export function Health({ open }: { open: (id: string) => void }) {
  const [data, setData] = useState<{ report: Report; names: Map<string, Summary> } | null>(null);
  const { error, run } = useAction();
  useEffect(() => void run(async () => {
    const [report, all] = await Promise.all([api.health(MAX_AGE_DAYS), api.query("", {})]);
    setData({ report, names: new Map(all.map((s) => [s.id, s])) });
  }), [run]);
  if (!data) return <Problem text={error} />;
  const { report: r, names } = data;
  const entry = (id: string, extra?: string) => (
    <li key={id}><button type="button" className="quiet" onClick={() => open(id)}>{names.get(id)?.title}{extra && <small>{extra}</small>}</button></li>
  );
  const due = (id: string) => {
    const at = names.get(id)?.expiresAt;
    return at ? expiry(at, nowSecs()).text : undefined;
  };
  const clean = [r.expired, r.expiring, r.reused, r.weak, r.old].every((l) => l.length === 0);
  return (
    <div className="health">
      <h1>Salud</h1>
      <p>Revisión hecha en este equipo, sin consultar ningún servicio.</p>
      {clean && <p className="allgood">Sin problemas: nada caducado, repetido, débil ni con más de un año.</p>}
      {r.expired.length > 0 && <section className="bad"><h2>Tokens caducados</h2><p>Ya no deberían funcionar. Renuévalos o elimínalos.</p><ul>{r.expired.map((id) => entry(id, due(id)))}</ul></section>}
      {r.expiring.length > 0 && <section className="warn"><h2>Caducan en menos de 30 días</h2><p>Prepara el relevo antes de que dejen de funcionar.</p><ul>{r.expiring.map((id) => entry(id, due(id)))}</ul></section>}
      {r.reused.length > 0 && <section className="bad"><h2>Secretos repetidos</h2><p>Si se filtra uno, quedan expuestos todos los del grupo.</p>{r.reused.map((g) => <ul key={g[0]}>{g.map((id) => entry(id))}</ul>)}</section>}
      {r.weak.length > 0 && <section className="warn"><h2>Contraseñas débiles</h2><p>Para las que no generó PassGestor es una estimación.</p><ul>{r.weak.map((id) => entry(id))}</ul></section>}
      {r.old.length > 0 && <section><h2>Sin cambios en más de un año</h2><ul>{r.old.map((id) => entry(id))}</ul></section>}
    </div>
  );
}
