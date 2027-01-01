# Política de seguridad

*Reports in English are welcome.*

## Informar de una vulnerabilidad

**No abras una incidencia pública.** Usa el formulario privado de GitHub: pestaña **Security** del repositorio, botón **Report a vulnerability**.

Incluye, si puedes:

- la versión de PassGestor y de Windows;
- los pasos para reproducir el problema y qué consigue un atacante;
- un archivo de ejemplo creado para la prueba. **Nunca envíes tu bóveda ni contraseñas reales.**

El proyecto lo mantienen voluntarios. El objetivo es responder en 7 días y acordar contigo una fecha de publicación, normalmente dentro de los 90 días siguientes al aviso. Si quieres, se te citará en la nota de la corrección. No hay programa de recompensas.

## Versiones con soporte

Solo la última versión publicada recibe correcciones.

## Estado de la revisión

- PassGestor **no ha pasado una auditoría de seguridad externa**.
- De sus bibliotecas criptográficas, `chacha20poly1305` tuvo una auditoría de NCC Group sobre una versión muy anterior. No nos consta ninguna de `argon2`, `zeroize` ni `secrecy`.
- Los binarios publicados no tienen firma de código. Se publican con hashes SHA-256 y una atestación de procedencia de GitHub.

## Dentro del modelo de amenazas

Interesa especialmente cualquier forma de:

- leer datos de una bóveda sin la contraseña maestra ni la clave de recuperación, o reducir el coste de adivinarla;
- modificar un archivo `.vault` sin que se detecte al abrirlo;
- ejecutar código o agotar la memoria con un `.vault`, CSV o JSON manipulado;
- perder datos por un fallo durante el guardado;
- sesgar el generador de contraseñas o falsear la entropía que anuncia;
- obtener desde la interfaz un secreto que no se ha pedido mostrar, o invocar un comando no permitido;
- que PassGestor genere tráfico de red;
- que un secreto copiado llegue al historial o a la nube de Windows, o no se borre;
- acceder a la bóveda después de un bloqueo;
- abrir una bóveda con los datos que Windows Hello deja en disco, sin pasar por él.

## Fuera del modelo de amenazas

Son límites conocidos, no vulnerabilidades:

- programas maliciosos con tu usuario, de administrador o en el núcleo: keyloggers, inyección de código, lectura de memoria;
- lectura de la memoria con la bóveda abierta, o de los archivos de hibernación. Se recomienda BitLocker;
- **restos de la contraseña maestra en la memoria de WebView2.** Se teclea en la interfaz web, donde no es posible garantizar el borrado. Se vacía el campo al enviar y se recarga la interfaz al bloquear;
- programas que lean el portapapeles mientras contiene un secreto, o que ignoren las marcas de exclusión;
- sustituir la bóveda por una versión antigua y válida: se avisa si se detecta, pero no se puede impedir sin conexión;
- el tráfico que Windows o el actualizador de WebView2 generen por su cuenta, fuera de los procesos de la aplicación;
- con **Windows Hello** activado: quien pueda superarlo en ese equipo, por ejemplo conociendo el PIN, abre la bóveda. También un programa malicioso que engañe al usuario para que lo confirme;
- el plazo para volver a pedir la contraseña maestra es una ayuda para no olvidarla, no una barrera: quien pueda editar los archivos de la aplicación puede alargarlo, aunque seguirá necesitando Windows Hello;
- contraseñas maestras débiles, su pérdida, la coacción y el phishing;
- copias antiguas tras cambiar la contraseña: siguen abriéndose con la anterior hasta que las elimines.

## Documentación técnica

- [Especificación del formato binario, modelo de amenazas y arquitectura](docs/FASE-1-ESPECIFICACION.md)
- [Verificador independiente del formato](tools/verify_golden.mjs)
- [Superficie de comandos de la interfaz](src-tauri/src/command_list.rs) y [permisos](src-tauri/capabilities/main.json)
- [Política de dependencias](deny.toml)
