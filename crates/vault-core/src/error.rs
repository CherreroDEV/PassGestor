/// Errores del nucleo. Ninguno transporta rutas, secretos ni detalles criptograficos.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("el archivo no es una boveda")]
    NotAVault,
    #[error("version de formato no soportada")]
    UnsupportedVersion,
    #[error("cabecera mal formada")]
    MalformedHeader,
    #[error("parametros KDF fuera de rango")]
    KdfParamsOutOfRange,
    /// Contrasena incorrecta o slot manipulado: son indistinguibles por diseno.
    #[error("no se pudo desbloquear la boveda")]
    UnlockFailed,
    /// La clave es correcta, pero la cabecera o el contenido han cambiado.
    #[error("la boveda esta danada o ha sido manipulada")]
    Tampered,
    #[error("la boveda fue creada por una version mas reciente")]
    UnsupportedSchema,
    /// La clave de este equipo no corresponde a la version actual de la boveda.
    #[error("la clave de este equipo ya no sirve")]
    StaleDeviceKey,
    #[error("contenido de la boveda no valido")]
    MalformedPayload,
    #[error("la boveda no tiene clave de recuperacion")]
    NoRecovery,
    #[error("clave de recuperacion mal escrita")]
    InvalidRecoveryKey,
    #[error("la contrasena maestra es demasiado debil")]
    WeakPassword,
    #[error("valor no valido: {0}")]
    InvalidInput(&'static str),
    #[error("se ha superado el tamano maximo")]
    TooLarge,
    #[error("la boveda ya esta abierta")]
    InUse,
    #[error("otro programa ha modificado la boveda")]
    Conflict,
    #[error("ya existe un archivo con ese nombre")]
    AlreadyExists,
    #[error("no encontrado")]
    NotFound,
    #[error("las ubicaciones de red no estan permitidas")]
    NetworkLocation,
    #[error("formato de importacion no reconocido")]
    UnknownImportFormat,
    #[error("la exportacion esta cifrada; exportala sin cifrar")]
    EncryptedImport,
    #[error("el generador aleatorio del sistema ha fallado")]
    Rng,
    #[error("no hay memoria suficiente para derivar la clave")]
    OutOfMemory,
    #[error("error interno de cifrado")]
    Crypto,
    #[error("error de entrada/salida: {0:?}")]
    Io(std::io::ErrorKind),
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::NotFound => Self::NotFound,
            kind => Self::Io(kind),
        }
    }
}
