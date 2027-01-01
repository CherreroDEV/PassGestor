# PassGestor

Gestor de **contraseñas, claves de API y notas seguras** para Windows, cifrado y 100 % sin conexión. Todo se guarda en un archivo `.vault` que solo está donde tú lo pongas: sin cuenta, sin nube y sin telemetría.

*[English summary below](#english).*

> [!WARNING]
> **PassGestor no ha pasado una auditoría de seguridad externa.** Usa algoritmos estándar y tiene una batería de pruebas amplia, pero ningún experto independiente lo ha revisado. Tenlo en cuenta antes de confiarle tus únicas copias y conserva siempre un respaldo.

## Qué guarda

| Tipo | Campos principales |
|---|---|
| **Contraseña** | Usuario, contraseña, sitios web, código 2FA (TOTP), historial |
| **Clave de API o token** | Proveedor, entorno (`dev`, `staging`, `prod` u otro), variable de entorno, identificador público, secreto, token de refresco, permisos, caducidad, rotaciones |
| **Nota segura** | Texto multilínea para claves PEM/SSH, códigos de recuperación o configuración |

### Agrupaciones

- **Grupos propios**, con nombre, descripción y color, para reunir por ejemplo todo lo de un proyecto: contraseñas, claves de API y notas. Una entrada puede estar en varios grupos sin duplicarse, y eliminar un grupo nunca elimina sus entradas.
- **Vista por correo** automática: reúne las cuentas que usan la misma dirección y muestra cuántas son.
- **Filtros** por tipo y entorno, y búsqueda, dentro de cualquier grupo.

Los grupos se guardan cifrados dentro de la bóveda, como todo lo demás.

Además:

- **Generador** de contraseñas y de frases de palabras en español o inglés, con su entropía exacta. Puedes activar o quitar los símbolos, evitar caracteres parecidos y excluir los que no quieras.
- **Revisión de salud** local: tokens caducados o que caducan en menos de 30 días, secretos repetidos, contraseñas débiles o antiguas.
- **Copia como `VARIABLE=secreto`** para archivos de entorno.
- **Portapapeles protegido:** se borra solo y queda fuera del historial y de la nube de Windows.
- **Desbloqueo con Windows Hello** opcional: huella, cara o PIN. Viene desactivado.
- **Acceso rápido** opcional desde los iconos ocultos, junto al reloj: al cerrar la ventana, el programa sigue a un clic.
- **Bloqueo automático** por inactividad, al minimizar u ocultar, al bloquear Windows y al suspender.
- **Importación** desde KeePass, KeePassXC y Bitwarden, y copias de seguridad cifradas automáticas.

## Instalación

Descarga uno de estos archivos de la página de *Releases*:

| Archivo | Para quién | Tamaño |
|---|---|---|
| `PassGestor_…_x64-setup.exe` | Instalación para tu usuario, sin permisos de administrador | ~290 MB |
| `PassGestor_…_x64_es-ES.msi` | Instalación para todo el equipo | ~285 MB |
| `PassGestor_…_x64-portable.zip` | Sin instalar, por ejemplo en un USB | ~3 MB |

La aplicación ocupa unos 8 MB. Los instaladores incluyen el instalador sin conexión de Microsoft WebView2 para no descargar nada; Windows 11 ya lo trae, así que ahí basta el portable.

### Aviso de Windows SmartScreen

Los binarios **no están firmados**, porque un certificado de firma de código tiene un coste anual. Windows mostrará «Windows protegió su PC» y «Editor desconocido». Es lo esperable, pero el aviso no distingue un archivo legítimo de uno falsificado, así que comprueba la descarga antes de continuar:

```powershell
Get-FileHash .\PassGestor_0.3.0_x64-setup.exe -Algorithm SHA256
```

El resultado debe coincidir con la línea correspondiente de `SHA256SUMS.txt`. Con [GitHub CLI](https://cli.github.com) puedes comprobar también que el archivo se compiló en este repositorio:

```powershell
gh attestation verify .\PassGestor_0.3.0_x64-setup.exe --repo CherreroDEV/PassGestor
```

Si no coincide, no lo ejecutes. Si prefieres no fiarte de binarios ajenos, [compílalo tú](#compilar-desde-el-código).

## Windows Hello

Puedes abrir la bóveda con tu huella, tu cara o tu PIN de Windows en lugar de escribir la contraseña maestra cada vez. Se activa en **Ajustes → Windows Hello**, necesita un equipo con TPM 2.0 y vale solo para ese equipo.

- La contraseña maestra sigue funcionando siempre, y se pide cada cierto tiempo para que no la olvides: 14 días por defecto, entre 1 y 90.
- No es una simple pregunta de sí o no: la clave de la bóveda se guarda cifrada con una clave de Windows Hello que hay que desbloquear para poder usarla.
- **Es más cómodo, pero algo menos seguro.** Quien pueda pasar Windows Hello en ese equipo, por ejemplo sabiendo tu PIN, podrá abrir la bóveda.
- Cambiar la contraseña maestra lo desactiva.
- Combina bien con **Ajustes → Acceso rápido**: al abrir la ventana desde los iconos ocultos, lo ofrece directamente.

## Copiar o mover tu bóveda

La bóveda es un archivo `.vault` independiente: puedes copiarlo a un USB, a otro disco o a otro equipo, y abrirlo allí con la misma contraseña maestra.

- Cópialo con la bóveda bloqueada o la aplicación cerrada.
- Las copias `.bak` automáticas están en la misma carpeta, así que no protegen si falla el disco. Guarda de vez en cuando una copia en otro sitio.
- Cada copia es independiente: los cambios de una no llegan a las demás, y no se pueden combinar.
- Una copia antigua se abre con la contraseña maestra que tenía entonces.

## Cómo se protege la bóveda

```mermaid
flowchart TD
    P["Contraseña maestra"] --> A1["Argon2id<br/>128 MiB, 3 pasadas, sal única"]
    R["Clave de recuperación (opcional)<br/>160 bits aleatorios"] --> A2["Argon2id<br/>otra sal"]
    A1 --> K1["KEK 1"]
    A2 --> K2["KEK 2"]
    K1 -- "XChaCha20-Poly1305" --> D["DEK<br/>256 bits aleatorios"]
    K2 -- "XChaCha20-Poly1305" --> D
    D -- "XChaCha20-Poly1305<br/>nonce nuevo en cada guardado" --> C["Contenido cifrado<br/>con relleno que oculta su tamaño"]
    H["Cabecera de 320 bytes"] -. "autenticada (AAD)" .-> C
```

- **Nada de criptografía propia:** se usan las bibliotecas de [RustCrypto](https://github.com/RustCrypto).
- **Cualquier bit alterado** en la cabecera o el contenido impide abrir la bóveda.
- **Cambiar la contraseña maestra cambia también la clave de cifrado.** Quien tenga una copia antigua no podrá leer las versiones futuras.
- **El guardado es atómico** y se verifica antes de sustituir el archivo anterior.
- **La interfaz no recibe secretos** salvo que pidas verlos; copiar va directo de Rust al portapapeles.

El detalle completo, byte a byte, está en la [especificación](docs/FASE-1-ESPECIFICACION.md).

## Qué protege y qué no

| Protege frente a | No protege frente a |
|---|---|
| Robo del archivo, del disco o de una copia | Programas maliciosos en tu equipo, como keyloggers |
| Modificación o corrupción del archivo | Alguien con permisos de administrador en tu Windows |
| Uso del equipo desatendido, tras el bloqueo | Lectura de la memoria con la bóveda abierta, o de `hiberfil.sys` |
| Historial y sincronización del portapapeles | Programas que lean el portapapeles mientras el secreto está ahí |
| Cortes de luz durante un guardado | Una contraseña maestra débil, o su olvido sin clave de recuperación |

La contraseña maestra se teclea en la interfaz web integrada, así que pasa por la memoria de WebView2, donde no es posible garantizar su borrado. En la [política de seguridad](SECURITY.md) hay más detalles.

## Comprueba tú mismo el formato

[`tools/verify_golden.mjs`](tools/verify_golden.mjs) abre archivos `.vault` **sin usar el código de PassGestor**: sigue la especificación con OpenSSL. Necesita Node.js 24.7 o posterior y nada más.

Con los archivos de referencia del repositorio:

```powershell
node tools/verify_golden.mjs
```

Con tu propia bóveda. Solo la lee y muestra recuentos, nunca el contenido:

```powershell
node tools/verify_golden.mjs C:\ruta\a\mi-boveda.vault
```

También sirve como garantía de futuro: aunque PassGestor desapareciera, el formato está documentado y se puede leer con herramientas estándar.

## Compilar desde el código

Requisitos en Windows 10 u 11:

1. [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) con «Desarrollo para el escritorio con C++».
2. [Rust](https://rustup.rs). La versión exacta se instala sola.
3. [Node.js](https://nodejs.org) 26.
4. Para los instaladores, además, [7-Zip](https://www.7-zip.org) y [PowerShell 7](https://learn.microsoft.com/powershell/scripting/install/installing-powershell-on-windows).

Descarga el código, entra en su carpeta e instala las dependencias de la interfaz:

```powershell
npm ci
```

Compila solo el programa, que quedará en `target\release\passgestor.exe`:

```powershell
npx tauri build --no-bundle
```

O compila y verifica todo lo que se publica, en la carpeta `artifacts`:

```powershell
pwsh tools/build-release.ps1
```

La primera vez, este último paso descarga NSIS, WiX y WebView2. La conexión solo hace falta para compilar.

La compilación del ejecutable es determinista: con las mismas herramientas, dos compilaciones en carpetas distintas del mismo equipo dieron archivos idénticos. Entre equipos puede variar si cambia la versión de MSVC, y los instaladores incluyen marcas de tiempo.

### Pruebas

```powershell
cargo test --workspace
```
```powershell
npm test
```

Para probar la aplicación real de principio a fin, primero se genera una variante especial que nunca se publica:

```powershell
npm run e2e:build
```
```powershell
node tools/e2e.mjs
```

Y para observar las conexiones del programa y de WebView2 mientras se ejecuta:

```powershell
pwsh tools/check-network.ps1 target\release\passgestor.exe
```

## Estructura

| Carpeta | Contenido |
|---|---|
| `crates/vault-core` | Formato, cifrado, generador, TOTP y auditoría. Sin `unsafe` ni dependencias de Windows |
| `crates/os-guard` | Portapapeles, memoria y eventos de Windows. El único código propio con `unsafe` |
| `src-tauri` | Ventana, permisos y los 46 comandos que puede usar la interfaz |
| `ui` | Interfaz en React y TypeScript |
| `tools` | Verificador, pruebas y publicación |

## Contribuir y licencia

Lee [CONTRIBUTING.md](CONTRIBUTING.md) para proponer cambios y [SECURITY.md](SECURITY.md) para informar de una vulnerabilidad en privado.

El código tiene licencia [MIT](LICENSE). Las dos listas de palabras tienen licencia **CC BY 4.0** y están modificadas respecto a las originales: la española es de victordargallo (proyecto `diceware`) y la inglesa, de la Electronic Frontier Foundation. Los detalles están en [LICENSES.md](crates/vault-core/wordlists/LICENSES.md). Las demás licencias figuran en [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt).

---

## English

**PassGestor** is an offline, encrypted manager for passwords, API keys and secure notes on Windows. The interface is in Spanish. Everything lives in a single `.vault` file: no account, no cloud, no telemetry. Windows Hello unlock is available and off by default. Entries can belong to several groups at once, and logins are also grouped automatically by email address.

- **Cryptography:** Argon2id (128 MiB) derives a key that wraps a random data key; contents are sealed with XChaCha20-Poly1305 and the whole header is authenticated. It relies on RustCrypto libraries.
- **Not externally audited.** It has an extensive test suite, but no independent expert has reviewed it. Keep a backup.
- **Unsigned binaries:** Windows SmartScreen will warn you. Check downloads against `SHA256SUMS.txt`, or run `gh attestation verify <file> --repo CherreroDEV/PassGestor`.
- **Out of scope:** malware on your machine, administrator access, memory inspection while unlocked, and weak master passwords.
- **Verify the format yourself:** `node tools/verify_golden.mjs my.vault` opens a vault using OpenSSL only, with none of this project's code (Node.js 24.7+).
- **Build:** install the Visual Studio C++ Build Tools, Rust and Node.js 26, then run `npm ci` and `npx tauri build --no-bundle`.

The [format specification](docs/FASE-1-ESPECIFICACION.md) and the [security policy](SECURITY.md) are in Spanish. Reports in English are welcome.
