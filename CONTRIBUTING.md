# Contribuir

Gracias por tu interés. Para un cambio grande, abre antes una incidencia y lo comentamos. Si crees haber encontrado una vulnerabilidad, sigue [SECURITY.md](SECURITY.md) y no la publiques.

## Antes de enviar un cambio

El [README](README.md#compilar-desde-el-código) explica cómo preparar el entorno. Estas comprobaciones, que también ejecuta la integración continua, deben pasar:

```powershell
npm run build
```
```powershell
npm test
```
```powershell
cargo fmt --all --check
```
```powershell
cargo clippy --workspace --all-targets --locked -- -D warnings
```
```powershell
cargo test --workspace --locked
```
```powershell
node tools/verify_golden.mjs
```

## Reglas del proyecto

- **Sin red.** No se aceptan actualizadores, telemetría ni dependencias que se conecten.
- **Sin criptografía propia.** Solo se componen primitivas de RustCrypto.
- **El formato es un contrato.** Cualquier cambio en el contenido exige subir `SCHEMA`, añadir la migración, un archivo de referencia nuevo y actualizar la especificación y el verificador. Los archivos de referencia existentes no se modifican nunca.
- **`unsafe` solo en `os-guard`**, con un comentario `SAFETY` que lo justifique.
- **Los secretos no cruzan a la interfaz** salvo que se pida mostrarlos, y no aparecen en errores ni registros.
- **Cada dependencia nueva se justifica** en la propuesta. Tras cambiarlas, ejecuta `node tools/third-party.mjs` y `cargo deny check`.
- Los cambios de seguridad incluyen una prueba que falle sin ellos.

Al contribuir aceptas que tu código se publique con licencia MIT.
