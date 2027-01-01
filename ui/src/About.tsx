import mit from "../../LICENSE?raw";

// Las direcciones son texto: abrirlas pondría en marcha un navegador.
export function About({ version, portable }: { version: string; portable: boolean }) {
  return (
    <div className="about">
      <h1>PassGestor {version}</h1>
      <p>Gestor de contraseñas y credenciales cifrado y sin conexión.{portable && " Versión portable."} Código abierto con licencia MIT.</p>
      <p className="notice">Este programa no ha pasado una auditoría de seguridad externa.</p>
      <section>
        <h2>Lista de palabras en español</h2>
        <p>Basada en <cite>wordlist_es.txt</cite>, del proyecto <cite>diceware</cite>, © 2024 victordargallo, con licencia Creative Commons Atribución 4.0 Internacional (CC BY 4.0).</p>
        <p><strong>La lista ha sido modificada:</strong> se han retirado 416 de las 8192 entradas originales (términos ofensivos o sensibles, siglas y grafías extranjeras). Quedan 7776.</p>
        <p className="address">https://github.com/ulif/diceware</p>
        <p className="address">https://creativecommons.org/licenses/by/4.0/</p>
      </section>
      <section>
        <h2>Lista de palabras en inglés</h2>
        <p>Basada en <cite>EFF Large Wordlist for Passphrases</cite>, © 2016 Electronic Frontier Foundation, con licencia Creative Commons Atribución 4.0 Internacional (CC BY 4.0).</p>
        <p><strong>La lista ha sido modificada:</strong> se han retirado los números de dados y 4 de las 7776 entradas (drop-down, felt-tip, t-shirt y yo-yo). Quedan 7772.</p>
        <p className="address">https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt</p>
        <p className="address">https://creativecommons.org/licenses/by/4.0/</p>
      </section>
      <p className="hint">Ambas obras se ofrecen sin garantías. Sus autores no respaldan este programa.</p>
      <details>
        <summary>Licencia MIT de PassGestor</summary>
        <pre>{mit}</pre>
      </details>
    </div>
  );
}
