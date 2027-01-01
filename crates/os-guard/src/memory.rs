/// Mantiene una region residente en RAM (fuera del archivo de paginacion).
/// No protege frente a la hibernacion.
#[derive(Debug)]
pub struct LockedRegion {
    #[cfg(windows)]
    ptr: *const core::ffi::c_void,
    #[cfg(windows)]
    len: usize,
}

// SAFETY: el puntero solo se entrega a VirtualUnlock; nunca se desreferencia y
// la llamada es valida desde cualquier hilo del proceso.
#[cfg(windows)]
unsafe impl Send for LockedRegion {}

impl LockedRegion {
    /// Mejor esfuerzo: `None` si el sistema no lo permite.
    #[cfg(windows)]
    pub fn new((ptr, len): (*const u8, usize)) -> Option<Self> {
        use windows_sys::Win32::System::Memory::VirtualLock;
        let ptr = ptr.cast();
        // SAFETY: VirtualLock valida el rango y devuelve 0 si no es accesible.
        let ok = unsafe { VirtualLock(ptr, len) };
        (ok != 0).then_some(Self { ptr, len })
    }

    #[cfg(not(windows))]
    pub fn new(_region: (*const u8, usize)) -> Option<Self> {
        None
    }
}

#[cfg(windows)]
impl Drop for LockedRegion {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Memory::VirtualUnlock;
        // SAFETY: mismo rango que se bloqueo; si ya se libero, la llamada falla sin efecto.
        unsafe { VirtualUnlock(self.ptr, self.len) };
    }
}
