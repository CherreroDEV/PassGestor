use super::{Reply, now};
use crate::dto::Failure;
use crate::hello::{Device, MAX_DAYS, backend, new_name};
use crate::state::{App, lock};
use secrecy::SecretString;
use serde::Serialize;
use tauri::{State, WebviewWindow};
use vault_core::{Error, Session};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HelloStatus {
    /// Este equipo tiene TPM 2.0 y Windows Hello configurado.
    available: bool,
    enabled: bool,
    /// Toca escribir la contrasena maestra antes de volver a usarlo.
    expired: bool,
    max_days: u32,
}

fn check_days(days: u32) -> Result<(), Failure> {
    if (1..=MAX_DAYS).contains(&days) { Ok(()) } else { Err(Error::InvalidInput("dias").into()) }
}

/// Estado de una boveda de la lista o, sin `reference`, de la que esta abierta.
#[tauri::command(async)]
pub fn hello_status(app: State<'_, App>, reference: Option<String>) -> Reply<HelloStatus> {
    let vault_id = match reference {
        Some(r) => lock(&app.store).recent().iter().find(|v| v.id == r).map(|v| v.vault_id),
        None => Some(app.vault().session()?.vault_id()),
    };
    let available = backend::is_available();
    let devices = lock(&app.hello);
    let device = vault_id.and_then(|id| devices.find(id));
    Ok(HelloStatus {
        available,
        enabled: device.is_some(),
        expired: device.is_some_and(|d| d.expired(now())),
        max_days: device.map_or(14, |d| d.max_days),
    })
}

/// Exige la contrasena maestra. Ningun bloqueo queda tomado mientras Windows
/// pregunta al usuario, para que la boveda pueda cerrarse entretanto.
#[tauri::command(async)]
pub fn hello_enable(app: State<'_, App>, password: SecretString, max_days: u32) -> Reply<()> {
    check_days(max_days)?;
    let vault_id = app.vault().with_session(|s| s.verify_password(&password).map(|()| s.vault_id()))?;
    let name = new_name()?;
    let enroll = || -> Reply<Option<String>> {
        let mut challenge = [0; 32];
        getrandom::fill(&mut challenge).map_err(|_| Error::Rng)?;
        backend::create(&name)?;
        let secret = backend::sign(&name, &challenge)?;
        let wrap = app.vault().with_session(|s| {
            if s.vault_id() != vault_id {
                return Err(Error::Conflict);
            }
            s.wrap_for_device(&password, &secret)
        })?;
        let device = Device { name: name.clone(), challenge, wrap, password_at: now(), max_days };
        Ok(lock(&app.hello).insert(device).map_err(Error::from)?)
    };
    match enroll() {
        Ok(replaced) => {
            if let Some(old) = replaced {
                backend::delete(&old);
            }
            Ok(())
        }
        Err(e) => {
            backend::delete(&name);
            Err(e)
        }
    }
}

#[tauri::command(async)]
pub fn hello_disable(app: State<'_, App>) -> Reply<()> {
    let vault_id = app.vault().session()?.vault_id();
    app.revoke_hello(vault_id);
    Ok(())
}

#[tauri::command(async)]
pub fn hello_set_days(app: State<'_, App>, max_days: u32) -> Reply<()> {
    check_days(max_days)?;
    let vault_id = app.vault().session()?.vault_id();
    lock(&app.hello).set_days(vault_id, max_days);
    Ok(())
}

#[tauri::command(async)]
pub fn hello_unlock(app: State<'_, App>, window: WebviewWindow, reference: &str) -> Reply<bool> {
    let path = app.path_of(reference)?;
    let vault_id = lock(&app.store).recent().iter().find(|v| v.id == reference).map(|v| v.vault_id);
    let device = vault_id.and_then(|id| lock(&app.hello).find(id).cloned()).ok_or(Error::StaleDeviceKey)?;
    if device.expired(now()) {
        return Err(Failure::HELLO_EXPIRED);
    }
    let opened = backend::sign(&device.name, &device.challenge).map_err(Failure::from).and_then(|secret| {
        app.install(|| {
            let s = Session::open_with_device(app.fs.clone(), &path, &device.wrap, &secret)?;
            let security = s.payload().security;
            Ok((s, security))
        })
    });
    match opened {
        Ok((security, older)) => {
            super::vaults::apply_security(&window, security);
            Ok(older)
        }
        Err(e) => {
            // Una clave que ya no sirve no volvera a servir: se retira.
            if e == Error::StaleDeviceKey.into() {
                app.revoke_hello(device.wrap.vault_id);
            }
            Err(e)
        }
    }
}
