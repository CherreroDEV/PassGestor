include!("src/command_list.rs");

fn main() {
    // Las DLL enlazadas de forma estatica se buscan solo en System32, antes incluso de `main`.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
        // Marca de tiempo derivada del contenido: dos compilaciones iguales dan el mismo binario.
        println!("cargo:rustc-link-arg-bins=/Brepro");
    }
    println!("cargo:rerun-if-changed=src/command_list.rs");
    // Declararlos hace que ninguno sea accesible sin permiso explicito en `capabilities/`.
    let manifest = tauri_build::AppManifest::new().commands(COMMANDS);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest)).expect("tauri-build");
}
