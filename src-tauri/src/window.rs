//! Creacion de la ventana con WebView2 endurecido.
use std::path::Path;
use tauri::webview::NewWindowResponse;
use tauri::{AppHandle, Url, WebviewWindowBuilder};

/// Los `--disable-features` iniciales son los que `wry` aplica por defecto y hay
/// que repetir al definir argumentos propios. El resto reduce el trafico de fondo
/// y los volcados del propio WebView2; la regla de resolucion impide que su
/// proceso de red traduzca ningun nombre de dominio.
const BROWSER_ARGS: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection \
--disable-background-networking --disable-component-update --disable-crash-reporter --disable-breakpad \
--disable-domain-reliability --disable-sync --no-pings \
--host-resolver-rules=\"MAP * ~NOTFOUND, EXCLUDE *.localhost, EXCLUDE localhost\"";

pub fn create(app: &AppHandle, folder: &Path) -> tauri::Result<()> {
    let config = app.config().app.windows[0].clone();
    WebviewWindowBuilder::from_config(app, &config)?
        .data_directory(folder.join("webview"))
        .additional_browser_args(BROWSER_ARGS)
        .on_navigation(is_app_url)
        .on_new_window(|_, _| NewWindowResponse::Deny)
        .build()?;
    Ok(())
}

fn is_app_url(url: &Url) -> bool {
    let local = url.scheme() == "http" && url.host_str() == Some("tauri.localhost") && url.port().is_none();
    let dev = cfg!(debug_assertions) && url.host_str() == Some("localhost") && url.port() == Some(1420);
    local || dev
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_app_origin_is_navigable() {
        let ok = |u: &str| is_app_url(&Url::parse(u).expect("url"));
        assert!(ok("http://tauri.localhost/") && ok("http://tauri.localhost/index.html"));
        for bad in [
            "https://example.com/",
            "http://tauri.localhost.example.com/",
            "http://tauri.localhost:8080/",
            "file:///C:/Windows/win.ini",
            "data:text/html,x",
            "about:blank",
        ] {
            assert!(!ok(bad), "{bad}");
        }
    }
}
