# PassGestor — Fase 1: Especificación y arquitectura

Estado: **aprobada el 2027-01-01** · Formato de bóveda: **v1** · Fecha: 2027-01-01

Este documento es normativo para las fases 2–4. «DEBE» indica un requisito comprobable por test o por el checklist de la Fase 4.

## 0. Resumen y desviaciones respecto al encargo

Objetivo: gestor y generador de contraseñas para Windows, 100 % offline, con instalador y modo portable. No son objetivos: sincronización, extensión de navegador, autotype, móvil, multiusuario ni exportación en claro.

Puntos donde el encargo, tomado literalmente, no funciona o promete más de lo que se puede cumplir:

| # | Encargo | Realidad | Resolución |
|---|---|---|---|
| D1 | `rand_core` con `OsRng` | `OsRng` se eliminó en `rand_core` 0.10, la versión que usa RustCrypto actual | `getrandom::SysRng`, su sucesor directo: el mismo CSPRNG del sistema |
| D2 | Cambiar la contraseña maestra sin re-cifrar | Con toda la cabecera en el AAD, cualquier cambio de cabecera obliga a re-cifrar el payload. Además, conservar la DEK permitiría a quien tenga un backup antiguo y la contraseña antigua leer las versiones futuras | El cambio de contraseña **rota la DEK** y re-cifra. Si había clave de recuperación, se emite una nueva |
| D3 | Contraseña maestra solo en RAM de Rust | Si se teclea en un `<input>`, pasa por la memoria de WebView2, donde JS no permite borrado garantizado | **Decidido:** campo integrado en la app, con exposición mínima (§4.5) y riesgo residual declarado |
| D4 | Cero llamadas de red | Nuestro código puede garantizarlo. WebView2 es un componente de Microsoft con procesos y actualizador propios; la CSP no los gobierna | Endurecimiento (§4.6), verificación con captura de tráfico en la Fase 4 y regla de firewall opcional |
| D5 | Librerías «auditadas» | NCC Group auditó `chacha20poly1305` en 2020, en una versión muy anterior a la 0.11. No nos consta auditoría formal de `argon2`, `zeroize` ni `secrecy` | Se mantienen por ser el estándar de facto, con versiones fijadas, vectores oficiales y `cargo-deny` |
| D6 | Padding aleatorio | Un padding solo aleatorio se filtra al comparar varios guardados: el mínimo observado converge al tamaño real | Redondeo a bloques **más** un número aleatorio de bloques (§2.6) |

## 1. Modelo de amenazas

### 1.1 Activos

1. Contraseña maestra y clave de recuperación.
2. DEK y KEK.
3. Contenido de las entradas: contraseñas, semillas TOTP, notas, campos, historial **y metadatos** (títulos, URL, usuarios).
4. Integridad y disponibilidad del archivo de bóveda.

### 1.2 Adversarios cubiertos

| ID | Adversario | Capacidad | Defensa |
|---|---|---|---|
| A1 | Ladrón del archivo | Copia `.vault`, `.bak` o un disco; ataque offline ilimitado | Argon2id 128 MiB, salt por slot, XChaCha20-Poly1305. **La fortaleza final depende de la contraseña maestra** |
| A2 | Manipulador del archivo | Modifica, trunca o intercambia bytes | Toda la cabecera autenticada; parser estricto; límites KDF antes de reservar memoria |
| A3 | Observador de metadatos | Ve tamaños y fechas de muchas versiones | Padding por bloques. Las fechas y la frecuencia de guardado siguen siendo visibles |
| A4 | Persona ante el equipo desatendido | Usa la sesión abierta | Auto-bloqueo por inactividad, minimizado, suspensión y bloqueo de Windows |
| A5 | Historial, nube y monitores del portapapeles | Leen el portapapeles por mecanismos normales | Formatos de exclusión y borrado temporizado |
| A6 | Contenido hostil importado | CSV/JSON malicioso, HTML en campos | Parsers en Rust con límites, React sin HTML crudo, CSP, IPC mínimo |
| A7 | Fallo eléctrico o cierre abrupto | Interrumpe la escritura en cualquier punto | Guardado atómico, verificación y backups |
| A8 | Dependencia comprometida | Introduce código en la compilación | Lockfiles, pocas dependencias, `cargo-deny`, `ignore-scripts` en npm. Se reduce, no se elimina |

### 1.3 Fuera de alcance

- Malware activo con el mismo usuario, administrador o kernel: keyloggers, lectura de memoria, inyección, sustitución del ejecutable.
- Ataques físicos en caliente (cold boot, DMA) y volcados de RAM con la bóveda abierta.
- `hiberfil.sys` y `pagefile.sys`: `VirtualLock` evita la paginación, **no** la hibernación. Recomendación: BitLocker.
- Monitores de portapapeles que ignoren los formatos de exclusión. Mientras el secreto esté ahí, cualquier proceso del usuario puede leerlo.
- Borrado forense en SSD o de copias externas (File History, OneDrive, instantáneas).
- Coacción, phishing y contraseñas maestras débiles. **No hay recuperación posible** sin contraseña ni clave de recuperación.
- Denegación de servicio: quien puede escribir el archivo puede destruirlo.

### 1.4 Propiedades que conviene conocer

- **Rollback:** sustituir la bóveda por una versión antigua válida no es detectable criptográficamente offline. Mitigación: contador `revision` dentro del payload y última revisión vista en la configuración local; si retrocede, se avisa. Quien pueda editar ambos archivos elude el aviso.
- **AEAD sin key commitment:** Poly1305 no compromete la clave. Los ataques conocidos (*partitioning oracles*) necesitan un oráculo que responda a archivos elegidos por el atacante; aquí no existe. No se añade ninguna construcción extra.
- **Backups tras cambiar la contraseña:** siguen abriéndose con la anterior. La app ofrecerá eliminarlos en ese momento.

## 2. Especificación binaria `.vault` v1

### 2.1 Convenciones

Enteros sin signo **little-endian**. Offsets en bytes, intervalos `[inicio, fin)`. Cabecera de tamaño fijo: **320 bytes**. Los campos reservados DEBEN ser cero; otro valor provoca rechazo.

```text
0        32             160             288        312       320                   EOF
├─PREFIJO─┼──── SLOT 0 ───┼──── SLOT 1 ───┼──NONCE───┼──LEN────┼── PAYLOAD CIFRADO ──┤
│  32 B   │  contraseña   │ recuperación  │ payload  │ payload │ ciphertext ‖ tag 16 │
│         │    128 B      │    128 B      │   24 B   │   8 B   │                     │
└─────────┴───────────────┴───────────────┴──────────┴─────────┘
└───────────── cabecera: 320 B, íntegra en el AAD del payload ─┘
```

### 2.2 Prefijo `[0, 32)`

| Offset | Tam. | Campo | Valor |
|---|---|---|---|
| 0 | 8 | `magic` | `89 50 47 56 0D 0A 1A 0A` (`\x89PGV\r\n\x1a\n`; detecta transferencias en modo texto) |
| 8 | 2 | `format_version` | `1` |
| 10 | 2 | `header_len` | `320` |
| 12 | 1 | `aead_id` | `1` = XChaCha20-Poly1305 |
| 13 | 1 | `slot_count` | `2` |
| 14 | 2 | `reserved` | `0` |
| 16 | 16 | `vault_id` | Aleatorio, fijo durante la vida de la bóveda |

### 2.3 Slot de clave (128 bytes; inicio en 32 y en 160)

| Rel. | Tam. | Campo | Valor |
|---|---|---|---|
| +0 | 1 | `slot_type` | `0` vacío · `1` contraseña · `2` recuperación |
| +1 | 1 | `kdf_id` | `1` = Argon2id, versión `0x13` |
| +2 | 2 | `reserved` | `0` |
| +4 | 4 | `m_cost` | KiB. Defecto `131072` (128 MiB) |
| +8 | 4 | `t_cost` | Defecto `3` |
| +12 | 4 | `p_cost` | Defecto `4` |
| +16 | 32 | `salt` | Aleatorio por slot; nuevo en cada envoltura |
| +48 | 24 | `wrap_nonce` | Aleatorio; nuevo en cada envoltura |
| +72 | 32 | `wrapped_dek` | DEK cifrada |
| +104 | 16 | `wrap_tag` | Tag Poly1305 |
| +120 | 8 | `reserved` | `0` |

El slot 0 DEBE ser de tipo 1. El slot 1 DEBE ser de tipo 2, o de tipo 0 con sus 128 bytes a cero. La presencia de clave de recuperación es, por tanto, visible.

### 2.4 Cola de cabecera y payload

| Offset | Tam. | Campo | Notas |
|---|---|---|---|
| 288 | 24 | `payload_nonce` | Aleatorio, **nuevo en cada guardado** |
| 312 | 8 | `payload_len` | Ciphertext + tag. DEBE ser `tamaño_archivo − 320` |
| 320 | `payload_len` | `payload` | `ciphertext ‖ tag[16]` |

Archivo mínimo: 320 + 65 536 + 16 = **65 872 bytes**.

### 2.5 Derivación, envoltura y AAD

`ctx(s)` es la cadena ASCII `s` rellenada con `0x00` hasta 24 bytes.

```text
secreto_slot0 = UTF-8( NFC(contraseña) )      sin recortar espacios
secreto_slot1 = 20 bytes de la clave de recuperación

KEK = Argon2id(v=0x13, P=secreto, S=salt, m, t, p, tagLen=32)        sin K ni X

AAD_wrap    = ctx("PassGestor/v1/dek-wrap") ‖ cabecera[0..32] ‖ slot[0..72]      (128 B)
wrapped_dek ‖ wrap_tag = XChaCha20-Poly1305(KEK, wrap_nonce, AAD_wrap, DEK)

AAD_payload = ctx("PassGestor/v1/payload") ‖ cabecera[0..320]                    (344 B)
payload     = XChaCha20-Poly1305(DEK, payload_nonce, AAD_payload, plaintext)
```

Por qué dos AAD distintos:

- `AAD_wrap` solo contiene campos que **no cambian al guardar**. Así la KEK se destruye justo después de desbloquear: los guardados normales copian los slots byte a byte y solo necesitan la DEK. No puede incluir `wrapped_dek`, que sería circular.
- `AAD_payload` cubre los 320 bytes, incluidos ambos slots completos. Cambiar cualquier bit de la cabecera impide abrir la bóveda.

**Independencia de nonces.** `payload_nonce`, el `wrap_nonce` del slot 0 y el del slot 1 son tres valores aleatorios independientes, usados además con claves distintas. Guardar regenera solo `payload_nonce` y reautentica la cabecera actualizada con la DEK, sin la KEK.

NFC evita que una `ñ` o una `á` compuestas de otra forma por otro teclado dejen al usuario fuera.

**Clave de recuperación:** 160 bits aleatorios, mostrados en Base32 Crockford (32 caracteres) más 4 de control (los primeros 20 bits de `SHA-256("PassGestor/v1/recovery-check" ‖ clave)`), en 9 grupos de 4. Se muestra una vez y nunca se guarda.

### 2.6 Plaintext y padding

```text
plaintext = json_len (u64) ‖ json (UTF-8) ‖ 0x00 …

L        = 8 + json_len
B        = max(65536, siguiente_potencia_de_2(L) / 16)
longitud = ceil(L / B) · B + r · B          r uniforme en {0,1,2,3}, nuevo por guardado
```

El relleno va cifrado, así que su contenido es irrelevante; lo que importa es la longitud. Aunque un observador reúna muchas versiones y deduzca `r = 0`, solo conoce el tamaño redondeado a `B`. Límite: `L ≤ 64 MiB`, es decir, plaintext ≤ 76 MiB.

### 2.7 Esquema lógico del payload (JSON)

```text
Payload { schema: 3, revision: u64, name, created_at, modified_at,
          security: { autolock_secs, clipboard_secs, lock_on_minimize, block_capture },
          groups: [Group],
          entries: [Entry] }

Group   { id: 16 bytes hex, name, description,
          color: none | red | orange | green | teal | blue | purple | pink }

Entry   { id: 16 bytes hex, title, category, tags[], notes*, favorite, created_at, modified_at,
          custom: [{ id, label, value*, hidden }],
          groups: [id de Group],
          data: { login: Login } | { api_key: ApiKey } | { secure_note: { content* } } }

Login   { username, password*, password_origin, password_changed_at, urls[],
          totp: { secret*, algorithm, digits, period }?,
          history: [{ password*, replaced_at }] }

ApiKey  { provider, environment: dev | staging | prod | { custom: nombre }, variable, key_id,
          secret*, refresh_token*, scopes[], expires_at?, secret_changed_at,
          history: [{ key_id, secret*, refresh_token*, replaced_at }] }

Los historiales guardan un máximo de 20 elementos.

password_origin = Generated { entropy_bits } | Manual | Imported
* = secreto: envuelto en SecretString, nunca incluido en listados
```

Los ajustes de seguridad viven **dentro** del payload para que queden autenticados. Un `schema` superior al soportado, un tipo de entrada o un campo desconocidos provocan rechazo sin escribir: es preferible no abrir a perder datos en silencio. Los esquemas 1 (todas las entradas eran inicios de sesión) y 2 (sin grupos) se migran al abrir y se reescriben en el siguiente guardado; la copia `.bak` conserva el original. Cada esquema admite exactamente sus campos. Una versión de PassGestor anterior al esquema 3 no puede abrir una bóveda ya actualizada, y avisa de ello. Los tiempos son segundos Unix.

JSON, y no un formato binario, porque se parsea solo tras autenticar, ya forma parte del árbol de Tauri y facilita las migraciones. Contrapartida: `serde_json` puede dejar en el heap copias temporales de cadenas con escapes sin poner a cero.

#### Grupos

La relación es N:M y se guarda en un solo sitio: cada entrada contiene los identificadores de sus grupos, sin repetidos. Una asignación a un grupo inexistente impide guardar. El orden de `groups` es el que elige el usuario. Los nombres no pueden repetirse, sin distinguir mayúsculas; el límite es de 500 grupos.

- Eliminar un grupo borra su identificador de todas las entradas y no modifica nada más en ellas.
- Cambiar los grupos de una entrada no altera su fecha de modificación.
- Nombres, descripciones, colores y asignaciones existen solo dentro del payload cifrado. La cabecera no varía y el archivo de preferencias no los contiene.

La **vista por correo** no se almacena. Se calcula en cada consulta, con la bóveda abierta, a partir del usuario de los inicios de sesión: se quitan los espacios de los extremos, se pasa a minúsculas y se descarta lo que no tenga forma de correo.

### 2.8 Algoritmo de apertura (orden obligatorio)

1. Tamaño del archivo entre 65 872 bytes y el máximo; `magic`, versión, `header_len`, `aead_id`, reservados y forma canónica de los slots.
2. Límites KDF **antes de reservar memoria**: `65536 ≤ m ≤ 1048576` KiB, `3 ≤ t ≤ 16`, `1 ≤ p ≤ 8`.
3. `payload_len = tamaño − 320`, y `payload_len − 16` múltiplo de 65 536.
4. Argon2id → KEK. Abrir el slot. Un fallo aquí es `UnlockFailed`: contraseña incorrecta **o** slot manipulado, indistinguibles por diseño.
5. Destruir la KEK y la memoria de trabajo de Argon2.
6. Abrir el payload. Un fallo aquí, con la DEK ya válida, es `Tampered`: corrupción o manipulación. Se ofrecen los backups.
7. Validar `json_len`, `schema` y los límites de los campos.

### 2.9 Ciclo de vida de las claves

| Operación | DEK | Slot 0 | Slot 1 | `payload_nonce` |
|---|---|---|---|---|
| Guardar | igual | igual | igual | **nuevo** |
| Cambiar contraseña | **nueva** | nuevo | nueva clave, si existía | nuevo |
| Abrir con recuperación | **nueva** | nuevo (obliga a fijar contraseña) | nueva clave | nuevo |
| Activar recuperación | igual | igual | nuevo | nuevo |
| Revocar recuperación | **nueva** | nuevo | vacío | nuevo |
| Subir parámetros KDF | igual | nuevo | igual | nuevo |
| Exportar cifrado | nueva, con otro `vault_id` | nuevo | vacío | nuevo |

Si falla `SysRng`, la operación se aborta. No hay fuente alternativa. Con nonces aleatorios de 192 bits, la colisión es despreciable para cualquier número realista de guardados.

### 2.10 Guardado atómico y backups

1. Releer del disco el `payload_nonce`. Si no es el último conocido, otro proceso modificó la bóveda: error `Conflict`, sin sobrescribir.
2. Serializar y cifrar en memoria.
3. Crear en el **mismo directorio** un temporal de nombre aleatorio, en modo exclusivo; escribir y `sync_all()`.
4. Releer el temporal y descifrarlo por completo para verificarlo.
5. Copiar la bóveda actual a `<nombre>.<unix_ms>.bak`, mediante temporal, `sync_all()` y renombrado.
6. Reemplazar con `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)`. `WRITE_THROUGH` hace que la llamada no regrese hasta completar el movimiento en disco; Windows no ofrece un `fsync` de directorio equivalente al de POSIX.
7. Solo entonces, purgar los backups sobrantes.

Un fallo en los pasos 1–5 deja intacta la bóveda original. Retención: **las 5 últimas versiones más una por día durante 7 días**; con «últimas N» a secas, cinco ediciones seguidas expulsarían cualquier copia útil. En exFAT o FAT, habituales en USB, el renombrado no está respaldado por journaling; ahí la red de seguridad son los backups.

**Bloqueo entre procesos.** Mientras una bóveda está abierta se mantiene `<nombre>.lock` en su carpeta, abierto sin compartición y con borrado al cerrar. Windows lo libera aunque el proceso muera, así que no quedan bloqueos huérfanos. Un segundo intento de apertura recibe `InUse`. Son tres capas: instancia única (Fase 3), este bloqueo y la comprobación de `payload_nonce` del paso 1, que cubre los casos que el bloqueo no ve, como enlaces duros o una herramienta de sincronización que sustituya el archivo.

**Rutas de red:** se rechazan rutas UNC y unidades remotas (`GetDriveTypeW`). Abrir `\\servidor\x.vault` generaría tráfico SMB, rompería el requisito offline y podría filtrar credenciales NTLM.

## 3. Generador y auditoría

### 3.1 Muestreo uniforme

```text
uniforme(n):  limite = 2^32 − (2^32 mod n)
              repetir x = u32 de SysRng hasta que x < limite
              devolver x mod n
```

### 3.2 Contraseñas

Longitud de 8 a 128. Conjuntos disjuntos tras deduplicar y excluir ambiguos (`0 O 1 l I`). Símbolos: ASCII imprimible no alfanumérico. El usuario puede excluir además cualquier carácter: se retira del alfabeto antes de generar, así que el resultado sigue siendo uniforme y la entropía mostrada, exacta. Un conjunto que quede vacío deja de exigirse.

La opción «al menos uno de cada conjunto» se implementa generando la cadena completa y **rechazándola entera** si falta algún conjunto. Insertar caracteres a la fuerza sesgaría la distribución. El resultado es uniforme sobre el subconjunto válido y la entropía es exacta por inclusión-exclusión:

```text
H = L·log2(A) + log2( Σ_{S ⊆ conjuntos} (−1)^|S| · ((A − |S|_chars) / A)^L )
```

`|S|_chars` es el total de caracteres de los conjuntos de `S`. Ejemplo: L = 20 con 94 símbolos y 4 conjuntos da 130,93 bits, frente a 131,09 sin la restricción. La fórmula se ha contrastado con enumeración exhaustiva en casos pequeños. Se rechazan configuraciones con probabilidad de aceptación inferior a 2⁻¹⁰.

### 3.3 Passphrases

`H = k·log2(W) + log2(10·k)` si se añade un dígito al final de una palabra elegida al azar. La capitalización es fija y suma **0 bits**. El separador es obligatorio y no alfanumérico: sin él, concatenaciones distintas podrían coincidir y la entropía anunciada sería falsa.

- **Inglés:** EFF Large Wordlist, filtrada a palabras `a–z`. Con 7 palabras se obtienen unos 90 bits. Requiere atribución.
- **Español:** 7776 palabras ASCII `a–z`, derivadas de `wordlist_es` del proyecto `diceware` (CC BY 4.0). Ninguna palabra es prefijo de otra. Origen y cambios en `crates/vault-core/wordlists/LICENSES.md`.

El SHA-256 de ambas listas queda fijado en un test.

### 3.4 Auditoría de salud

- **Reutilizadas:** comparación exacta en Rust.
- **Antiguas:** contraseñas y tokens sin cambios en 365 días.
- **Caducidad:** tokens caducados, y los que caducan en menos de 30 días, por orden de urgencia.
- **Débiles:** si la app generó la contraseña, se usa su entropía exacta. Para las escritas o importadas **no existe entropía exacta**, porque se desconoce el proceso que las creó. Se usa `zxcvbn` y la interfaz lo etiqueta como «estimación».

`zxcvbn` evalúa también la contraseña maestra: mínimo 12 caracteres y puntuación ≥ 3.

### 3.5 TOTP

RFC 6238 sobre `hmac` + `sha1`/`sha2`: SHA-1, SHA-256 y SHA-512, 6–8 dígitos, período configurable. El código propio se limita al contador y al truncado de RFC 4226, verificados con los vectores oficiales. Se aceptan secretos de 80 bits con aviso, porque muchos servicios los emiten. Depende de que el reloj del equipo sea correcto.

## 4. Arquitectura

### 4.1 Enfoques considerados

| Enfoque | A favor | En contra |
|---|---|---|
| **A. Núcleo Rust con todo el estado; React como vista (elegido)** | Secretos en JS solo al revelar; el núcleo se prueba sin interfaz | Más comandos IPC |
| B. Bóveda descifrada en React | Menos código | Todos los secretos en el heap de JS. Incumple §1.6 del encargo |
| C. Interfaz nativa en Rust, sin WebView | Elimina D3 y D4 | Abandona React/Tauri, que es requisito |

### 4.2 Repositorio

```text
PassGestor/
├─ Cargo.toml · Cargo.lock · rust-toolchain.toml · deny.toml
├─ package.json · package-lock.json · .npmrc (ignore-scripts=true, save-exact=true)
├─ docs/
├─ crates/
│  ├─ vault-core/               #![forbid(unsafe_code)]; sin Tauri ni API de Windows
│  │  ├─ src/
│  │  │  ├─ format.rs           parser y escritor de cabecera
│  │  │  ├─ crypto.rs           Argon2id, envoltura y AEAD
│  │  │  ├─ secret.rs           Key32, tipos con zeroize
│  │  │  ├─ model.rs            Payload, Entry y validación
│  │  │  ├─ vault.rs            crear, abrir, guardar, rotar
│  │  │  ├─ storage.rs          trait VaultFs, guardado atómico, backups
│  │  │  ├─ generator/          muestreo, contraseñas, passphrases, entropía
│  │  │  ├─ totp.rs · health.rs · search.rs · import/ · error.rs
│  │  ├─ wordlists/             en.txt · es.txt · LICENSES
│  │  └─ tests/
│  └─ os-guard/                 único crate propio con unsafe
│     └─ src/                   memory.rs · clipboard.rs · session_events.rs · fs_replace.rs
├─ src-tauri/
│  ├─ tauri.conf.json · build.rs · capabilities/main.json
│  └─ src/                      main.rs · state.rs · autolock.rs · webview.rs · dto.rs · commands/
└─ ui/
   ├─ index.html · vite.config.ts · tsconfig.json
   └─ src/                      ipc/ · state/ · views/ · components/ · icons/ · fonts/ · styles/
```

`VaultFs` abstrae las operaciones de disco. En producción usa `os-guard`; en los tests permite **inyectar un fallo en cada paso** de §2.10.

### 4.3 Estados de sesión

```text
SinBóveda ──elegir/crear──► Bloqueada ──desbloquear──► Abierta ──┐
                               ▲                                 │
                               └── inactividad · minimizar · ────┘
                                   suspensión · bloqueo de Windows · manual
```

Al bloquear, en este orden y **sin depender del frontend**: esperar al guardado en curso, destruir DEK y modelo en Rust, y recargar el WebView desde Rust. Un formulario sin guardar se pierde; por inactividad se avisa 15 s antes, al minimizar no. El borrado del portapapeles sigue activo tras el bloqueo y se ejecuta también al cerrar la app.

### 4.4 Contrato IPC

Reglas:

- `build.rs` declara los comandos en `AppManifest` y `capabilities/main.json` permite uno a uno solo los listados, para la única ventana `main`. Ningún permiso de plugins `fs`, `shell`, `http`, `opener` ni `updater`. Del núcleo de Tauri, solo escuchar eventos.
- **El frontend nunca envía ni recibe rutas para operar.** Los diálogos se abren desde Rust, que devuelve un identificador opaco y un nombre para mostrar.
- Los listados nunca contienen secretos; revelar es una llamada por campo.
- Todos los argumentos se validan en Rust. Los errores son códigos cerrados, sin rutas ni detalles criptográficos.

`FieldRef = username | password | notes | key_id | secret | refresh_token | env_line | content | custom(id) | history(index) | history_refresh_token(index)`

`env_line` es `VARIABLE=secreto`. Se rechaza si el secreto contiene caracteres de control: un salto de línea crearía otra asignación o se ejecutaría al pegarlo en una terminal. La semilla TOTP no se puede revelar.

| Comando | Entrada | Salida | Estado |
|---|---|---|---|
| `app_status` | — | `{ open, vaultName?, hasRecovery, lockReason?, portable, theme, version }` | cualquiera |
| `theme_set` / `tray_set` | `theme` / `enabled` | — | cualquiera |
| `vault_list_recent` / `vault_forget_recent` | — / `ref` | `[{ ref, name }]` / — | cualquiera |
| `vault_choose_existing` / `vault_choose_new` | — | `{ ref, name }?` | cualquiera |
| `vault_create` | `ref, password, withRecovery` | `{ recoveryKey? }` | bloqueada |
| `vault_unlock` | `ref, password` | `bool`: más antigua que la última vista | bloqueada |
| `vault_recover` | `ref, recoveryKey, newPassword` | `{ recoveryKey }` | bloqueada |
| `vault_lock` | — | — | abierta |
| `hello_status` | `ref?` | `{ available, enabled, expired, maxDays }` | cualquiera |
| `hello_enable` | `password, maxDays` | — | abierta |
| `hello_disable` / `hello_set_days` | — / `maxDays` | — | abierta |
| `hello_unlock` | `ref` | `bool`: más antigua que la última vista | bloqueada |
| `vault_change_password` | `current, next` | `{ recoveryKey? }` | abierta |
| `vault_set_recovery` | `password, enabled` | `{ recoveryKey? }` | abierta |
| `vault_upgrade_kdf` | `password, memoryMib, passes` | — | abierta |
| `backup_list` / `backup_restore` | `ref` / `ref, backupId, password` | `[{ id, date }]` / — | bloqueada |
| `backup_purge` | `password` | `{ deleted }` | abierta |
| `entry_query` | `text, filter` (tipo, entorno, favoritas, grupo, sin grupo, correo, categoría, etiqueta) | `EntrySummary[]` | abierta |
| `vault_overview` | — | `{ groups[] con recuento, ungrouped, emails[] con recuento, environments[] }` | abierta |
| `group_save` | `id?, name, description, color` | `id` | abierta |
| `group_delete` | `id` | — | abierta |
| `group_reorder` | `order`: todos los identificadores, una vez cada uno | — | abierta |
| `entry_set_groups` | `id, groups[]` | — | abierta |
| `entry_get` | `id` | `EntryDetail`, sin secretos | abierta |
| `entry_reveal` | `id, FieldRef` | `string` | abierta |
| `entry_save` | `id?, patch` (cada secreto: `keep` o `set`) | `{ id }` | abierta |
| `entry_delete` | `id` | — | abierta |
| `totp_code` | `id` | `{ code, remaining, period }` | abierta |
| `clipboard_copy` | `id, FieldRef?` (`null` = código TOTP) | segundos | abierta |
| `clipboard_copy_text` | `text` ya visible en la interfaz | segundos | cualquiera |
| `generate_password` / `generate_passphrase` | `options` | `{ value, entropyBits }` | cualquiera |
| `password_strength` | `text` | `{ score, estimatedBits }` | cualquiera |
| `health_report` | `maxAgeDays` | `{ reused[][], weak[], old[], expired[], expiring[] }`, solo ids | abierta |
| `import_open` | — | `{ format, count, skipped, invalidTotp }?` | abierta |
| `import_commit` / `import_cancel` | — | número de entradas / — | abierta |
| `export_encrypted` | `currentPassword, exportPassword` | `{ name }?` | abierta |
| `settings_get` / `settings_update` | — / `patch` | `Settings` | abierta |
| `session_touch` | — (máx. 1 cada 5 s, por actividad real) | — | abierta |

Eventos de Rust a la interfaz: `session-locked`, `lock-warning` (segundos) y `clipboard-cleared`. Ninguno transporta secretos.

`clipboard_copy` lleva el secreto de Rust al portapapeles **sin pasar por JavaScript**: copiar es más seguro que revelar, y la interfaz lo favorecerá.

Límites: inactividad de 30 s a 60 min (defecto 5 min), portapapeles de 5 a 120 s (defecto 20 s). Ninguno admite «nunca».

### 4.5 Secretos en memoria

- KEK, DEK y secretos del modelo usan `Zeroizing` o `SecretString`. La matriz de Argon2 se reserva aparte y se pone a cero tras su uso.
- `VirtualLock` *best-effort* sobre la página de la DEK. El resto del modelo descifrado puede paginarse.
- Release con `panic = "unwind"`: con `abort` no se ejecutarían los `Drop` que borran claves. Ningún `Debug` ni registro incluye secretos. Se solicita a Windows Error Reporting que excluya el heap.
- En la interfaz: inputs de contraseña no controlados, leídos una vez y vaciados al enviar; los valores revelados viven en el componente visible y se descartan a los 30 s o al desmontarse.
- **Residuo aceptado (D3):** WebView2, el IPC JSON y `serde_json` pueden conservar copias hasta que su memoria se reutilice. Recargar al bloquear reduce la ventana; no garantiza el borrado.

#### Windows Hello (opcional)

Desactivado por defecto. **No modifica el formato `.vault`**: la DEK envuelta para el equipo se guarda en `hello.json`, junto a las preferencias.

```text
firma  = RSA-2048 PKCS#1 v1.5 con SHA-256 (clave de Windows Hello, reto)   reto: 32 bytes aleatorios
clave  = HKDF-SHA256(salt = "PassGestor/v1/device-key", ikm = firma, info = vault_id)
AAD    = ctx("PassGestor/v1/device") ‖ vault_id
envoltura = XChaCha20-Poly1305(clave, nonce aleatorio, AAD, DEK)
```

La firma PKCS#1 v1.5 es determinista, por lo que el mismo reto reproduce la misma clave. Un simple `UserConsentVerifier`, que solo responde sí o no, se descartó: bastaría con alterar el programa para saltárselo.

- **Requiere TPM 2.0.** Sin él, Windows protegería la clave solo con el PIN, que se podría averiguar probando combinaciones sobre una copia del disco. Se comprueba que el equipo tiene TPM; no se atestigua que esa clave concreta resida en él, porque la atestación puede requerir conexión.
- **Activarlo exige la contraseña maestra**, y cancelar no deja ningún registro ni clave.
- **Cualquier rotación de la DEK lo revoca:** cambiar la contraseña maestra, renovar o revocar la clave de recuperación, o abrir con ella. También se borra la clave de Windows.
- **Caducidad:** pasados entre 1 y 90 días (14 por defecto) sin usar la contraseña maestra, se exige. Un reloj atrasado cuenta como caducado. Es una política de la aplicación, no una garantía criptográfica.
- El diálogo lo muestra otro proceso de Windows, que no puede ponerse delante por sí mismo. PassGestor le cede el primer plano y le da el foco una sola vez.
- Se ofrece automáticamente solo al arrancar; tras un bloqueo hay que pulsar el botón, porque puede no haber nadie delante.

#### Área de notificación (opcional)

Desactivada por defecto; se guarda en las preferencias, porque debe conocerse con la bóveda cerrada. Con ella activa, cerrar la ventana la oculta y deja un icono con las acciones abrir, bloquear y salir.

- Ocultar la ventana equivale a minimizarla: bloquea la bóveda si `lock_on_minimize` está activo. El bloqueo por inactividad, por Windows y el borrado del portapapeles siguen funcionando con la ventana oculta.
- Nunca se oculta sin icono: si no se pudo crear, cerrar la ventana sale de la aplicación.
- El icono no indica si hay una bóveda abierta ni su nombre.

### 4.6 Endurecimiento de WebView2

CSP de producción, más estricta que la pedida porque parte de `'none'`:

```text
default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self';
connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
```

`connect-src 'none'` bloquea el transporte IPC principal de Tauri (`http://ipc.localhost`). En Tauri 2.13.1 existe un respaldo por `postMessage` que se activa precisamente en ese caso (`scripts/ipc-protocol.js`). Se adopta y se cubre con un test de humo. Si una versión futura lo retirase, la alternativa documentada es `connect-src ipc: http://ipc.localhost`, que es local y no abre la red. Consecuencia: la consola mostrará un aviso inofensivo en la primera llamada.

| Control | Valor |
|---|---|
| `incognito` | `true`: sin caché ni perfil persistente |
| `generalAutofillEnabled` | `false`; por defecto es `true` |
| `devtools` | `false`, y sin la feature `devtools` en release |
| `browserExtensionsEnabled`, `zoomHotkeysEnabled` | `false` |
| `contentProtected` | `true`, desactivable: excluye la ventana de capturas |
| `freezePrototype`, `removeUnusedCommands` | `true` |
| Variables `WEBVIEW2_*` del entorno | Eliminadas al arrancar: permitirían inyectar depuración remota |
| Navegación y ventanas nuevas | Denegadas salvo el origen de la app |
| Menú contextual y atajos del navegador | `browserAcceleratorKeys: false`; el menú, mediante `with_webview` o cancelando el evento en la interfaz |
| Argumentos de Chromium | `--disable-background-networking --disable-component-update --disable-domain-reliability --disable-crash-reporter --disable-breakpad --disable-sync --no-pings --host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE *.localhost"`, conservando los `--disable-features` que `wry` pone por defecto |

Los argumentos son *best-effort*: Microsoft no garantiza su estabilidad. La prueba válida es la captura de tráfico de la Fase 4. Las URL de las entradas se copian; **no se abren**, porque abrirlas provocaría tráfico en otro programa.

### 4.7 Windows

- **Portapapeles:** en una sola apertura se escriben `CF_UNICODETEXT`, `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0` y `CanUploadToCloudClipboard = 0`. Al vencer, se compara el contenido mediante SHA-256 con sal efímera y se borra solo si coincide. Si el proceso muere de forma abrupta, el secreto queda en el portapapeles.
- **Eventos:** ventana oculta de nivel superior con `WTSRegisterSessionNotification` (`WTS_SESSION_LOCK`) y `WM_POWERBROADCAST` (`PBT_APMSUSPEND`).
- **Carga de DLL:** `SetDefaultDllDirectories`, y `/DEPENDENTLOADFLAG:0x800` en el enlazado, para que la versión portable no cargue DLL plantadas en la carpeta de descargas.
- **Instancia única** mediante el plugin oficial.
- **Instalación:** NSIS por usuario, sin administrador, y MSI. `webviewInstallMode: offlineInstaller`, que añade unos 127 MB y evita descargas al instalar.
- **Portable:** `.exe` con un marcador `portable.flag` junto a él; la configuración se guarda en esa carpeta. Requiere WebView2 en el equipo, incluido en Windows 11.
- **Configuración en claro:** solo tema, rutas recientes y última `revision` por bóveda. Delata la existencia y ubicación de las bóvedas; se puede vaciar. Si se activa Windows Hello, se añade `hello.json`, cuya única parte sensible está cifrada.

## 5. Dependencias

Versiones estables comprobadas el 2027-01-01 en crates.io y npm. Se fijan con lockfile; compilación con `--locked` y `npm ci`. Toolchain: Rust 1.101.0 (MSVC).

### 5.1 Rust — `vault-core`

| Crate | Versión | Features | Justificación |
|---|---|---|---|
| `argon2` | 0.6.0 | `alloc`, `zeroize`, sin defaults | KDF RFC 9106. `parallel` queda fuera: sin él, desbloquear tarda unos 147 ms en el equipo de desarrollo (mediana, release), y evita añadir `rayon` |
| `chacha20poly1305` | 0.11.0 | `alloc`, `zeroize`, sin defaults | AEAD; borra su clave en `Drop` |
| `getrandom` | 0.4.4 | `sys_rng` | `SysRng`, sucesor de `OsRng` |
| `rand_core` | 0.10.1 | — | Traits `TryRng`/`TryCryptoRng`; permite un RNG determinista **solo en tests** |
| `zeroize` | 1.9.2 | `derive` | Borrado que el compilador no elimina |
| `secrecy` | 0.10.3 | `serde` | Acceso explícito a secretos y `Debug` censurado |
| `hkdf` | 0.13.0 | — | Clave de equipo para Windows Hello |
| `hmac` / `sha1` / `sha2` | 0.13.0 / 0.11.0 / 0.11.3 | `zeroize` | TOTP. SHA-1 solo por compatibilidad con RFC 6238 |
| `subtle` | 2.6.1 | — | Comparaciones en tiempo constante |
| `data-encoding` | 2.12.0 | `alloc` | Base32 de TOTP y Crockford, hexadecimal |
| `unicode-normalization` | 0.1.26 | — | NFC de la contraseña maestra |
| `serde` / `serde_json` | 1.0.230 / 1.0.158 | `derive` / `float_roundtrip` | Payload e importación JSON |
| `csv` | 1.4.0 | — | Importación; evita un parser propio |
| `zxcvbn` | 3.1.2 | — | Estimación offline para contraseñas no generadas |
| `thiserror` | 2.0.30 | — | Errores tipados sin datos sensibles |

### 5.2 Rust — `os-guard` y `src-tauri`

| Crate | Versión | Justificación |
|---|---|---|
| `windows-sys` | 0.101.0 | Enlaces oficiales de Microsoft; solo las features necesarias |
| `tauri` / `tauri-build` | 2.13.1 / 2.8.1 | Rama estable; la 3.x está en alfa |
| `tauri-plugin-single-instance` | 2.5.5 | Evita dos escritores en el mismo equipo |
| `rfd` | 0.18.0 | Diálogos nativos desde Rust. Evita `tauri-plugin-dialog`, que arrastra `tauri-plugin-fs` |

Desarrollo: `proptest` 1.12.0, `tempfile` 3.27.0, `cargo-deny` 0.22.3.

Descartadas: `totp-rs` (unas líneas sobre `hmac` bastan), `arboard` (sin el control necesario del número de secuencia), `uuid` y `time` (innecesarias), y los plugins `fs`, `http`, `shell`, `updater`, `store` y `log`.

`deny.toml` prohibirá clientes HTTP y TLS en el grafo de Windows, orígenes distintos de crates.io, versiones retiradas y avisos RustSec. Limitación: la biblioteca estándar y `tokio` contienen código de sockets, así que el análisis estático no demuestra por sí solo la ausencia de red.

### 5.3 npm

| Paquete | Versión | Uso |
|---|---|---|
| `react`, `react-dom` | 19.3.1 | Interfaz; escapa texto por defecto |
| `@tauri-apps/api` | 2.13.0 | `invoke` y `listen` |
| `vite` / `@vitejs/plugin-react` | 8.4.6 / 6.4.0 | Solo compilación |
| `typescript` | 7.1.2 | Solo compilación, `strict` |
| `@types/react` / `@types/react-dom` | 19.3.4 / 19.3.0 | Solo compilación |
| `@tauri-apps/cli` | 2.13.1 | Solo compilación |
| `vitest` / `jsdom` | 5.1.2 / 31.3.0 | Solo tests |

Son **tres dependencias de ejecución**. Sin gestor de estado, router, kit de componentes ni paquete de iconos: los SVG y las fuentes se incorporan al repositorio con su licencia. Un test fallará si aparece `dangerouslySetInnerHTML`, `localStorage`, `sessionStorage`, `indexedDB`, `fetch(` o una URL remota en `ui/src`.

## 6. Criterios de aceptación de la Fase 2

1. Vectores oficiales: Argon2id (RFC 9106), XChaCha20-Poly1305 (borrador IRTF), HOTP/TOTP (RFC 4226 y 6238).
2. Archivo de referencia: bytes fijos que DEBEN seguir abriéndose siempre.
3. Invertir **cada bit** de los 320 bytes de cabecera, y una muestra amplia del payload y su tag, DEBE impedir la apertura. Como cada intento que llega al KDF es caro, el barrido usa parámetros mínimos disponibles solo en tests.
4. Contraseña incorrecta, truncados, bytes sobrantes, slots intercambiados y parámetros KDF abusivos: rechazo sin pánico.
5. Nonces distintos en guardados sucesivos; DEK distinta tras cambiar la contraseña; la DEK antigua no abre la bóveda nueva.
6. Fallo inyectado en cada paso del guardado: siempre queda una bóveda íntegra, la anterior o la nueva.
7. Chi-cuadrado sobre el generador, con un control negativo que DEBE detectar un `% n` ingenuo sobre un byte.
8. Entropía contrastada con enumeración exhaustiva en espacios pequeños.
9. Propiedades: parsear bytes arbitrarios nunca provoca pánico; abrir(guardar(x)) = x.
10. `clippy -D warnings`, `cargo-deny` y medición real del tiempo de desbloqueo en este equipo.

**Estado: cumplidos el 2027-01-01.** Además, `tools/verify_golden.mjs` descifra el archivo de referencia con OpenSSL, sin usar el código Rust, lo que valida esta especificación de forma independiente.

## 7. Comprobaciones aún pendientes

Verificado en la Fase 3 sobre la aplicación compilada (`tools/e2e.mjs`): IPC con `connect-src 'none'`, React con `freezePrototype`, `SetDefaultDllDirectories` con WebView2, e instalación npm con `ignore-scripts`. `tools/check-network.ps1` no observó conexiones en 35 s de muestreo.

Verificado antes: versiones publicadas, eliminación de `OsRng`, respaldo `postMessage`, opciones de ventana de Tauri, offsets, padding y fórmula de entropía.

Requiere código en ejecución y se comprobará en su fase:

- **Fase 4, cumplido:** `trim-paths` elimina de los binarios las rutas del equipo de compilación y `tools/check-artifacts.ps1` lo comprueba dentro de cada instalador; las licencias de terceros se distribuyen con el programa.
- **Límite conocido:** la ausencia de tráfico se ha comprobado por muestreo de conexiones, no con una captura de paquetes prolongada. Sin certificado de firma de código, SmartScreen mostrará un aviso al instalar.
