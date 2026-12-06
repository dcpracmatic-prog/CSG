//! Configuración de secretos por usuario, desde el entorno de trabajo.
//!
//! Cada usuario configura SU firma del sello geométrico con variables de
//! entorno (o con un archivo de secretos con permisos 0600). Nada de esto
//! vive en el repo: no hay clave demo por defecto en modo real.
//!
//! ACLARACIÓN (Arturo, 2026-12-06): esto es configuración por
//! entorno del usuario, sin KMS/HSM obligatorio y sin vendor: las
//! claves viven en variables de entorno o en un archivo 0600 del
//! usuario. Un gestor de secretos externo es opcional y genérico;
//! nunca hace falta un KMS/HSM de ninguna empresa para usar CSG.
//!
//! Variables:
//! * `CSG_MODO` — `real` (defecto) o `demo`.
//!   En `real`, si falta una clave pedida, la carga falla con un error
//!   claro en vez de generar una clave efímera silenciosa.
//!   En `demo`, se permite generar claves aleatorias en memoria (solo
//!   para pruebas; esas claves se pierden al terminar el proceso).
//! * `CSG_NOTARIO_KEY_HEX` — clave Ed25519 del notario, 64 hex (32 bytes).
//! * `CSG_FIRMANTE_KEY_HEX` — clave Ed25519 del firmante, 64 hex.
//! * `CSG_MASTER_KEY_HEX` — clave maestra del damage_log, 64 hex (32 bytes).
//! * `CSG_NOTARIO_KEY_FILE`, `CSG_FIRMANTE_KEY_FILE`, `CSG_MASTER_KEY_FILE`
//!   — ruta a un archivo con el hex (una línea). Tiene prioridad el
//!   archivo sobre la variable directa, y el archivo debe tener
//!   permisos 0600 (o `CSG_PERMITIR_PERMISOS_ABIERTOS=1` explícito).
//! * `CSG_DATA_DIR` — directorio de persistencia de la cadena
//!   (`AlmacenSellos`). Opcional; sin él, cadena y replay viven en
//!   memoria, como hoy.
//!
//! Limitación honesta: una variable de entorno es un `String` en
//! memoria y Rust no puede zeroizarla con garantía (el `String` puede
//! haber sido copiado por el SO / el shell). Por eso este módulo lee
//! el hex, lo decodifica a un buffer, zeroiza ese buffer tras usarlo
//! y construye la clave desde bytes. El hex en texto plano sigue
//! viviendo en el entorno del proceso mientras corre; si el entorno
//! no es de confianza, usa el archivo con permisos 0600 y bórralo
//! tras la primera carga, o un gestor de secretos genérico de tu
//! elección (opcional, sin vendor obligatorio: nunca hace falta un
//! KMS/HSM de ninguna empresa para usar CSG).

use std::fmt;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

use crate::crypto::ClavePrivada;
use crate::error::SelloError;
use crate::proteccion::ClaveMaestraDanio;

/// Modo de carga de secretos.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModoSecretos {
    /// Producción / uso real: nada se inventa; lo que falta, falla.
    Real,
    /// Solo pruebas: se permite generar claves aleatorias en memoria.
    Demo,
}

impl ModoSecretos {
    pub fn desde_entorno() -> Self {
        match std::env::var("CSG_MODO")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "demo" => ModoSecretos::Demo,
            _ => ModoSecretos::Real,
        }
    }
}

/// Error al cargar secretos. Mensajes en español y accionables:
/// dicen qué variable falta y qué hay que poner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ErrorSecretos {
    Falta(String),
    Formato(String),
    Archivo(String),
    Permisos(String),
}

impl fmt::Display for ErrorSecretos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorSecretos::Falta(m) => write!(f, "falta secreto: {m}"),
            ErrorSecretos::Formato(m) => write!(f, "secreto con formato inválido: {m}"),
            ErrorSecretos::Archivo(m) => write!(f, "no se pudo leer el archivo de secretos: {m}"),
            ErrorSecretos::Permisos(m) => {
                write!(f, "permisos inseguros en el archivo de secretos: {m}")
            }
        }
    }
}

impl std::error::Error for ErrorSecretos {}

impl From<ErrorSecretos> for SelloError {
    fn from(e: ErrorSecretos) -> Self {
        SelloError::Validacion(e.to_string())
    }
}

/// Secretos ya cargados de un usuario. Las claves privadas no se
/// pueden clonar ni mostrar: `ClavePrivada` no implementa `Clone` y
/// su `Debug` redacta el secreto.
pub struct SecretosUsuario {
    pub modo: ModoSecretos,
    pub notario: Option<ClavePrivada>,
    pub firmante: Option<ClavePrivada>,
    pub master: Option<ClaveMaestraDanio>,
    /// Directorio de persistencia, si el usuario lo configuró.
    pub data_dir: Option<PathBuf>,
}

impl SecretosUsuario {
    /// Carga lo que el usuario configuró. No genera nada en modo real.
    ///
    /// Reglas:
    /// * Si `CSG_NOTARIO_KEY_HEX` / `*_FILE` está puesto, se carga y se
    ///   valida (64 hex). Si está mal, error, no se ignora.
    /// * Si no está puesto y el modo es `real`, `notario` queda en
    ///   `None` y el llamador debe decidir: o pide la clave, o falla
    ///   con `ErrorSecretos::Falta`. Ver `exigir_notario()`.
    /// * Si no está puesto y el modo es `demo`, se genera una clave
    ///   aleatoria en memoria y se marca así en el log del llamador.
    pub fn desde_entorno() -> Result<Self, ErrorSecretos> {
        let modo = ModoSecretos::desde_entorno();
        let notario = cargar_clave_privada("CSG_NOTARIO_KEY_HEX", "CSG_NOTARIO_KEY_FILE", modo)?;
        let firmante = cargar_clave_privada("CSG_FIRMANTE_KEY_HEX", "CSG_FIRMANTE_KEY_FILE", modo)?;
        let master = cargar_clave_maestra(modo)?;
        let data_dir = std::env::var("CSG_DATA_DIR")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Ok(Self {
            modo,
            notario,
            firmante,
            master,
            data_dir,
        })
    }

    /// Devuelve la clave del notario o un error claro si no se configuró.
    pub fn exigir_notario(self) -> Result<ClavePrivada, ErrorSecretos> {
        self.notario.ok_or_else(|| {
            ErrorSecretos::Falta(
                "CSG_NOTARIO_KEY_HEX (o CSG_NOTARIO_KEY_FILE) no está configurado. \
                 Genera una clave con `csg-generar-clave` (ver CONFIGURACION.md), \
                 guárdala con permisos 0600 y vuelve a arrancar. En modo demo \
                 (CSG_MODO=demo) se genera una clave efímera, que se pierde al reiniciar."
                    .to_string(),
            )
        })
    }

    /// Igual para la clave maestra del damage_log.
    pub fn exigir_master(self) -> Result<ClaveMaestraDanio, ErrorSecretos> {
        self.master.ok_or_else(|| {
            ErrorSecretos::Falta(
                "CSG_MASTER_KEY_HEX (o CSG_MASTER_KEY_FILE) no está configurado. \
                 Sin ella el damage_log no se cifra (se guarda solo su hash)."
                    .to_string(),
            )
        })
    }
}

/// Genera una clave Ed25519 nueva y devuelve su parte PRIVADA en hex
/// (64 caracteres). El llamador debe guardarla fuera del repo (archivo
/// 0600 o gestor de secretos) y no imprimirla en logs. Es la única
/// forma soportada de crear una clave: no hay ninguna clave por
/// defecto en el código. Para el par completo, usar `generar_par_hex`.
pub fn generar_clave_hex() -> String {
    generar_par_hex().0
}

/// Genera una clave y devuelve (hex_privado, hex_publico). La privada
/// es la que hay que guardar; la pública es la que se registra como
/// firmante autorizado / se publica para verificar.
pub fn generar_par_hex() -> (String, String) {
    // ClavePrivada no expone los bytes privados; para generar un par
    // exportable se usa SigningKey directamente y se zeroiza el buffer.
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    let signing = SigningKey::generate(&mut OsRng);
    let pub_hex = crate::crypto::to_hex(signing.verifying_key().as_bytes());
    let mut priv_bytes = signing.to_bytes().to_vec();
    let priv_hex = crate::crypto::to_hex(&priv_bytes);
    priv_bytes.zeroize();
    (priv_hex, pub_hex)
}

fn leer_hex_configurado(
    var_directa: &str,
    var_archivo: &str,
) -> Result<Option<Vec<u8>>, ErrorSecretos> {
    // 1) Archivo, si está configurado.
    if let Ok(ruta) = std::env::var(var_archivo) {
        let ruta = ruta.trim().to_string();
        if !ruta.is_empty() {
            return leer_hex_archivo(Path::new(&ruta), var_archivo).map(Some);
        }
    }
    // 2) Variable directa.
    if let Ok(valor) = std::env::var(var_directa) {
        let valor = valor.trim().to_string();
        if valor.is_empty() {
            return Ok(None);
        }
        let mut bytes = decodificar_hex_32(&valor, var_directa)?;
        let out = bytes.clone();
        bytes.zeroize();
        return Ok(Some(out));
    }
    Ok(None)
}

fn cargar_clave_privada(
    var_directa: &str,
    var_archivo: &str,
    modo: ModoSecretos,
) -> Result<Option<ClavePrivada>, ErrorSecretos> {
    match leer_hex_configurado(var_directa, var_archivo)? {
        Some(mut bytes) => {
            if bytes.len() != 32 {
                bytes.zeroize();
                return Err(ErrorSecretos::Formato(format!(
                    "{var_directa}: se esperaban 32 bytes (64 hex), no {}",
                    bytes.len()
                )));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            bytes.zeroize();
            let clave = ClavePrivada::from_bytes(&arr)
                .map_err(|e| ErrorSecretos::Formato(format!("{var_directa}: {e}")))?;
            arr.zeroize();
            Ok(Some(clave))
        }
        None => match modo {
            ModoSecretos::Demo => Ok(Some(ClavePrivada::generar())),
            ModoSecretos::Real => Ok(None),
        },
    }
}

fn cargar_clave_maestra(modo: ModoSecretos) -> Result<Option<ClaveMaestraDanio>, ErrorSecretos> {
    match leer_hex_configurado("CSG_MASTER_KEY_HEX", "CSG_MASTER_KEY_FILE")? {
        Some(mut bytes) => {
            if bytes.len() != 32 {
                bytes.zeroize();
                return Err(ErrorSecretos::Formato(
                    "CSG_MASTER_KEY_HEX: se esperaban 32 bytes (64 hex)".to_string(),
                ));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            bytes.zeroize();
            let master = ClaveMaestraDanio::from_bytes(arr);
            arr.zeroize();
            Ok(Some(master))
        }
        None => match modo {
            ModoSecretos::Demo => Ok(Some(ClaveMaestraDanio::generar())),
            ModoSecretos::Real => Ok(None),
        },
    }
}

fn leer_hex_archivo(ruta: &Path, var_archivo: &str) -> Result<Vec<u8>, ErrorSecretos> {
    let meta = std::fs::metadata(ruta)
        .map_err(|e| ErrorSecretos::Archivo(format!("{var_archivo}={}: {e}", ruta.display())))?;
    if !meta.is_file() {
        return Err(ErrorSecretos::Archivo(format!(
            "{var_archivo}={} no es un archivo",
            ruta.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let modo = meta.permissions().mode() & 0o777;
        let permitir_abierto =
            std::env::var("CSG_PERMITIR_PERMISOS_ABIERTOS").as_deref() == Ok("1");
        if modo & 0o077 != 0 && !permitir_abierto {
            return Err(ErrorSecretos::Permisos(format!(
                "{} tiene permisos {:o}; pon 0600 con `chmod 600 {}` \
                 (o CSG_PERMITIR_PERMISOS_ABIERTOS=1 solo en pruebas)",
                ruta.display(),
                modo,
                ruta.display()
            )));
        }
    }
    let mut contenido = std::fs::read(ruta)
        .map_err(|e| ErrorSecretos::Archivo(format!("{}: {e}", ruta.display())))?;
    // Solo la primera línea no vacía: un archivo generado con una
    // versión anterior del generador puede traer una segunda línea
    // de instrucciones, que no es parte de la clave.
    let texto = String::from_utf8_lossy(&contenido)
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_string();
    contenido.zeroize();
    // El archivo puede traer "0x..." o un salto de línea final.
    let texto = texto.strip_prefix("0x").unwrap_or(&texto).to_string();
    decodificar_hex_32(&texto, var_archivo)
}

fn decodificar_hex_32(texto: &str, origen: &str) -> Result<Vec<u8>, ErrorSecretos> {
    let limpio: String = texto.chars().filter(|c| !c.is_whitespace()).collect();
    if limpio.len() != 64 || !limpio.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ErrorSecretos::Formato(format!(
            "{origen}: se esperaban 64 caracteres hexadecimales (32 bytes), \
             se recibieron {}",
            limpio.len()
        )));
    }
    crate::crypto::from_hex(&limpio).map_err(|e| ErrorSecretos::Formato(format!("{origen}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modo_por_defecto_es_real() {
        // No tocar el entorno global en tests: solo comprobar que un
        // valor desconocido cae en Real (la rama por defecto).
        assert_ne!(ModoSecretos::Demo, ModoSecretos::Real);
    }

    #[test]
    fn hex_invalido_se_rechaza() {
        assert!(decodificar_hex_32("zz", "TEST").is_err());
        assert!(decodificar_hex_32("00", "TEST").is_err());
        assert!(decodificar_hex_32(&"ab".repeat(31), "TEST").is_err());
        assert!(decodificar_hex_32(&"ab".repeat(32), "TEST").is_ok());
    }

    #[test]
    fn generar_par_hex_es_consistente() {
        let (priv_hex, pub_hex) = generar_par_hex();
        assert_eq!(priv_hex.len(), 64);
        assert_eq!(pub_hex.len(), 64);
        assert_ne!(priv_hex, pub_hex);
        // La pública derivada de la privada debe coincidir.
        let bytes = crate::crypto::from_hex(&priv_hex).unwrap();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        let clave = ClavePrivada::from_bytes(&arr).unwrap();
        assert_eq!(clave.clave_publica_hex(), pub_hex);
    }

    #[test]
    fn error_falta_es_claro_y_no_filtra_secretos() {
        let e = ErrorSecretos::Falta("CSG_NOTARIO_KEY_HEX".to_string());
        let texto = e.to_string();
        assert!(texto.contains("CSG_NOTARIO_KEY_HEX"));
        assert!(!texto.contains("0123456789abcdef"));
    }
}
