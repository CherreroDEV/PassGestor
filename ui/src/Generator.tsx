import { useEffect, useState } from "react";
import { api, type Made, type PassphraseOptions, type PasswordOptions } from "./ipc";
import { Check, Input, Problem, SecretText, useAction } from "./ui";

const SYMBOLS = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

type Props = { copied: (s: number) => void; onUse?: undefined; onCancel?: undefined } | { onUse: (value: string) => void; onCancel: () => void; copied?: undefined };

export function Generator({ copied, onUse, onCancel }: Props) {
  const [phrase, setPhrase] = useState(false);
  const [p, setP] = useState<PasswordOptions>({ length: 20, upper: true, lower: true, digits: true, symbols: SYMBOLS, excludeAmbiguous: false, exclude: "" });
  // Se conserva la lista personalizada al apagar y volver a encender los símbolos.
  const [useSymbols, setUseSymbols] = useState(true);
  const [w, setW] = useState<PassphraseOptions>({ spanish: true, words: 7, separator: "-", capitalize: false, number: false });
  const [made, setMade] = useState<Made | null>(null);
  const [turn, setTurn] = useState(0);
  const { error, run } = useAction();

  useEffect(() => {
    let current = true;
    void run(async () => {
      setMade(null);
      const next = await (phrase ? api.passphrase(w) : api.password({ ...p, symbols: useSymbols ? p.symbols : "" }));
      if (current) setMade(next);
    });
    return () => { current = false; };
  }, [phrase, p, useSymbols, w, turn, run]);

  return (
    <div className="generator">
      {!onUse && <h1>Generador</h1>}
      <div className="tabs" role="group" aria-label="Tipo">
        <button type="button" aria-pressed={!phrase} onClick={() => setPhrase(false)}>Contraseña</button>
        <button type="button" aria-pressed={phrase} onClick={() => setPhrase(true)}>Frase de palabras</button>
      </div>
      <output className="made">
        {made ? <SecretText text={made.value} /> : <span>&nbsp;</span>}
        {made && <small>{made.entropyBits.toLocaleString("es", { maximumFractionDigits: 1 })} bits de entropía exacta</small>}
      </output>
      <Problem text={error} />
      {phrase ? (
        <div className="options">
          <label className="range">Palabras <input type="range" min={4} max={12} value={w.words} onChange={(e) => setW({ ...w, words: Number(e.target.value) })} /><b>{w.words}</b></label>
          <label className="pick">Idioma <select value={w.spanish ? "es" : "en"} onChange={(e) => setW({ ...w, spanish: e.target.value === "es" })}><option value="es">Español</option><option value="en">Inglés</option></select></label>
          <label className="pick">Separador <select value={w.separator} onChange={(e) => setW({ ...w, separator: e.target.value })}><option value="-">Guion</option><option value=".">Punto</option><option value="_">Guion bajo</option><option value=" ">Espacio</option></select></label>
          <Check label="Mayúscula inicial (no suma entropía)" checked={w.capitalize} onChange={(e) => setW({ ...w, capitalize: e.target.checked })} />
          <Check label="Añadir una cifra" checked={w.number} onChange={(e) => setW({ ...w, number: e.target.checked })} />
        </div>
      ) : (
        <div className="options">
          <label className="range">Longitud <input type="range" min={8} max={64} value={p.length} onChange={(e) => setP({ ...p, length: Number(e.target.value) })} /><b>{p.length}</b></label>
          <Check label="Mayúsculas" checked={p.upper} onChange={(e) => setP({ ...p, upper: e.target.checked })} />
          <Check label="Minúsculas" checked={p.lower} onChange={(e) => setP({ ...p, lower: e.target.checked })} />
          <Check label="Números" checked={p.digits} onChange={(e) => setP({ ...p, digits: e.target.checked })} />
          <Check label="Símbolos" name="use-symbols" checked={useSymbols} onChange={(e) => setUseSymbols(e.target.checked)} />
          {useSymbols && <Input label="Símbolos permitidos" name="symbols" className="mono" value={p.symbols} onChange={(e) => setP({ ...p, symbols: e.target.value })} />}
          <Check label="Evitar caracteres parecidos (0 O 1 l I)" name="ambiguous" checked={p.excludeAmbiguous} onChange={(e) => setP({ ...p, excludeAmbiguous: e.target.checked })} />
          <Input label="No usar estos caracteres" name="exclude" className="mono" maxLength={200} value={p.exclude} onChange={(e) => setP({ ...p, exclude: e.target.value })} hint="Escríbelos seguidos. Cuantos más excluyas, menor será la entropía." />
        </div>
      )}
      <div className="actions start">
        {onCancel && <button type="button" onClick={onCancel}>Cancelar</button>}
        <button type="button" onClick={() => setTurn(turn + 1)}>Generar otra</button>
        {onUse
          ? <button type="button" className="primary" disabled={!made} onClick={() => made && onUse(made.value)}>Usar esta contraseña</button>
          : <button type="button" className="primary" disabled={!made} onClick={() => made && run(async () => copied(await api.copyText(made.value)))}>Copiar</button>}
      </div>
    </div>
  );
}
