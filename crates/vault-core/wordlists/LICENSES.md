# Listas de palabras: autoría, licencias y cambios

El código de PassGestor usa licencia MIT. **Estas dos listas no**: conservan la licencia
Creative Commons de sus autores, que se aplica también a las versiones modificadas incluidas aquí.

Ambas se generan con `tools/build_wordlists.py`, que verifica el SHA-256 de las fuentes.
Sus hashes finales están fijados en los tests de `vault-core`.

## `es.txt` — lista española (7776 palabras)

- **Título:** `wordlist_es.txt`, del proyecto `diceware`.
- **Autoría:** © 2024 victordargallo.
- **Fuente:** <https://github.com/ulif/diceware/blob/b3138e95ee4054f579b52baf269eec4f68a6b9a7/diceware/wordlists/wordlist_es.txt>
- **Licencia:** Creative Commons Atribución 4.0 Internacional (CC BY 4.0),
  <https://creativecommons.org/licenses/by/4.0/>, según el fichero `COPYRIGHT` del proyecto.
- **Esta lista ha sido modificada.** Se han retirado 416 de las 8192 entradas originales: términos
  ofensivos o sensibles, siglas y grafías extranjeras. No se ha añadido ni alterado ninguna palabra.

## `en.txt` — lista inglesa (7772 palabras)

- **Título:** EFF Large Wordlist for Passphrases.
- **Autoría:** © 2016 Electronic Frontier Foundation.
- **Fuente:** <https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt>
- **Licencia:** Creative Commons Atribución 4.0 Internacional (CC BY 4.0),
  <https://creativecommons.org/licenses/by/4.0/>, según la política vigente de la EFF,
  <https://www.eff.org/copyright> (consultada el 2027-01-01).
- **Esta lista ha sido modificada.** Se han retirado los números de dados y 4 de las 7776 entradas
  (`drop-down`, `felt-tip`, `t-shirt`, `yo-yo`), porque contienen guion.

Las obras se ofrecen sin garantías. Ni los autores ni la EFF respaldan este proyecto.
La aplicación muestra estas atribuciones en la pantalla «Acerca de».
