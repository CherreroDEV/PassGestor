//! Windows Hello. No se limita a preguntar "es el usuario?": obtiene una firma que
//! solo puede producir la clave del TPM tras la huella, la cara o el PIN. De esa
//! firma se deriva la clave que abre la boveda.
use crate::foreground::BringDialogToFront;
use windows::Security::Credentials::{
    KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::core::{Array, HSTRING};
use windows_sys::Win32::System::TpmBaseServices::{TPM_DEVICE_INFO, Tbsi_GetDeviceInfo};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelloError {
    /// El usuario cancelo el dialogo o prefirio la contrasena.
    Canceled,
    /// Windows Hello no esta configurado, esta bloqueado o no hay TPM 2.0.
    Unavailable,
    /// La clave ya no existe, por ejemplo tras restablecer el PIN.
    Missing,
}

impl From<windows::core::Error> for HelloError {
    fn from(_: windows::core::Error) -> Self {
        Self::Unavailable
    }
}

fn check(status: KeyCredentialStatus) -> Result<(), HelloError> {
    match status {
        KeyCredentialStatus::Success => Ok(()),
        KeyCredentialStatus::UserCanceled | KeyCredentialStatus::UserPrefersPassword => Err(HelloError::Canceled),
        KeyCredentialStatus::NotFound => Err(HelloError::Missing),
        _ => Err(HelloError::Unavailable),
    }
}

/// Sin TPM, Windows guardaria la clave en disco protegida solo por el PIN, que se
/// podria averiguar probando combinaciones sobre una copia.
fn has_tpm2() -> bool {
    const TPM_VERSION_20: u32 = 2;
    let mut info = TPM_DEVICE_INFO { structVersion: 1, tpmVersion: 0, tpmInterfaceType: 0, tpmImpRevision: 0 };
    // SAFETY: se pasa el tamano exacto de una estructura local valida.
    let code = unsafe { Tbsi_GetDeviceInfo(size_of::<TPM_DEVICE_INFO>() as u32, (&raw mut info).cast()) };
    code == 0 && info.tpmVersion == TPM_VERSION_20
}

/// Consulta sin mostrar nada al usuario.
pub fn is_available() -> bool {
    has_tpm2() && KeyCredentialManager::IsSupportedAsync().and_then(|r| r.join()).unwrap_or(false)
}

/// Crea una clave con ese nombre. Windows pide la huella, la cara o el PIN.
pub fn create(name: &str) -> Result<(), HelloError> {
    if !is_available() {
        return Err(HelloError::Unavailable);
    }
    let option = KeyCredentialCreationOption::ReplaceExisting;
    let _front = BringDialogToFront::start();
    check(KeyCredentialManager::RequestCreateAsync(&HSTRING::from(name), option)?.join()?.Status()?)
}

/// Firma `challenge`. RSA PKCS#1 v1.5 es determinista: el mismo reto da siempre la
/// misma firma, que por eso puede servir de secreto.
pub fn sign(name: &str, challenge: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, HelloError> {
    let opened = KeyCredentialManager::OpenAsync(&HSTRING::from(name))?.join()?;
    check(opened.Status()?)?;
    let credential: KeyCredential = opened.Credential()?;
    let data = CryptographicBuffer::CreateFromByteArray(challenge)?;
    let _front = BringDialogToFront::start();
    let signed = credential.RequestSignAsync(&data)?.join()?;
    check(signed.Status()?)?;
    let mut raw = Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(&signed.Result()?, &mut raw)?;
    let out = Zeroizing::new(raw.to_vec());
    raw.zeroize();
    if out.len() < 256 { Err(HelloError::Unavailable) } else { Ok(out) }
}

/// Elimina la clave. Que no exista no es un error.
pub fn delete(name: &str) {
    if let Ok(action) = KeyCredentialManager::DeleteAsync(&HSTRING::from(name)) {
        let _ = action.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Solo consultas que no muestran ningun dialogo.
    #[test]
    fn unknown_keys_are_missing_and_queries_do_not_fail() {
        let _ = is_available();
        delete("PassGestor-prueba-inexistente");
        let result = sign("PassGestor-prueba-inexistente", &[0; 32]);
        assert!(matches!(result, Err(HelloError::Missing | HelloError::Unavailable)));
    }

    #[test]
    fn statuses_are_mapped() {
        assert_eq!(check(KeyCredentialStatus::Success), Ok(()));
        assert_eq!(check(KeyCredentialStatus::UserCanceled), Err(HelloError::Canceled));
        assert_eq!(check(KeyCredentialStatus::UserPrefersPassword), Err(HelloError::Canceled));
        assert_eq!(check(KeyCredentialStatus::NotFound), Err(HelloError::Missing));
        assert_eq!(check(KeyCredentialStatus::SecurityDeviceLocked), Err(HelloError::Unavailable));
    }

    /// Abre el dialogo real unos segundos y lo cancela; no hay que escribir nada.
    /// Sin `BringDialogToFront`, Windows 11 lo deja detras de la ventana activa.
    #[test]
    #[ignore = "abre el dialogo real de Windows Hello"]
    fn real_dialog_comes_to_the_front() {
        use crate::foreground::find_dialog;
        use std::time::Duration;
        use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
        assert!(is_available(), "este equipo no admite Windows Hello");
        // Uno cancelado tarda unos segundos en desaparecer.
        (0..200).take_while(|_| find_dialog().is_some()).for_each(|_| std::thread::sleep(Duration::from_millis(100)));
        assert!(find_dialog().is_none(), "ya habia un dialogo abierto");
        let name = HSTRING::from("PassGestor-prueba-de-foco");
        // SAFETY: consulta sin parametros.
        let active = || unsafe { GetForegroundWindow() };
        let front = BringDialogToFront::start();
        let request = KeyCredentialManager::RequestCreateAsync(&name, KeyCredentialCreationOption::ReplaceExisting)
            .expect("abrir el dialogo");
        let mut focused = false;
        for _ in 0..50 {
            std::thread::sleep(Duration::from_millis(100));
            focused = find_dialog().is_some_and(|d| d == active());
            if focused {
                break;
            }
        }
        drop(front);
        let _ = request.Cancel();
        delete("PassGestor-prueba-de-foco");
        assert!(focused, "el dialogo debe quedar delante");
    }

    #[test]
    #[ignore = "informativo: muestra si este equipo admite Windows Hello"]
    #[allow(clippy::print_stdout)]
    fn report_availability() {
        println!("TPM 2.0: {} | Windows Hello disponible: {}", has_tpm2(), is_available());
    }
}
