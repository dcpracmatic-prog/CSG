//! Protección por conatus y enfriamiento temporal (portabilidad parcial CSG)
//!
//! Cada intento fallido de sellado:
//! 1. Incrementa el conatus (endurecimiento exponencial).
//! 2. Registra una huella cifrada del intento (AES-GCM + Argon2).
//! 3. Tras un umbral configurable, la estructura entra en
//!    ENFRIAMIENTO temporal: deja de emitir sellos aceptados durante
//!    `enfriamiento_ms` y luego se recupera SOLA (conatus 1.0,
//!    0 fallos). Nunca es un cerrojo global irreversible: un error
//!    transitorio o de validación no puede envenenar el proceso hasta
//!    el reinicio (decisión de Arturo, 2026-12-06). El enfriamiento
//!    es por notario (un solo contexto); el retardo por conatus
//!    (backoff) se aplica en cada intento mientras tanto.
//!
//! La clave maestra del damage_log NO reside en el token; se inyecta
//! en tiempo de ejecución (o desde HSM en el futuro).

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use parking_lot::RwLock;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

use crate::error::{Result, SelloError};

/// Política de endurecimiento y enfriamiento temporal
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PoliticaConatus {
    /// Número de fallos que activa el enfriamiento temporal
    pub umbral_ruptura: u32,
    /// Factor multiplicativo del conatus por cada fallo (p.ej. 1.6)
    pub factor_endurecimiento: f64,
    /// Retardo base en milisegundos (escalado por conatus)
    pub retardo_base_ms: u64,
    /// Duración del enfriamiento tras alcanzar el umbral, en ms.
    /// Pasado este tiempo el notario se recupera solo (conatus 1.0,
    /// 0 fallos). Nunca es irreversible.
    pub enfriamiento_ms: u64,
}

impl Default for PoliticaConatus {
    fn default() -> Self {
        Self {
            umbral_ruptura: 5,
            factor_endurecimiento: 1.6,
            retardo_base_ms: 50,
            enfriamiento_ms: 30_000,
        }
    }
}

/// Milisegundos desde la época Unix (para el enfriamiento).
pub fn ahora_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Estado de protección asociado a un notario
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EstadoProteccion {
    pub intentos_fallidos: u32,
    pub conatus: f64,
    /// `true` solo mientras dura el enfriamiento temporal tras el
    /// umbral. NO es permanente: `revisar_enfriamiento` lo apaga
    /// solo cuando expira `enfriamiento_hasta_ms`.
    pub estructura_rota: bool,
    /// Instante (ms Unix) en que termina el enfriamiento, si lo hay.
    pub enfriamiento_hasta_ms: Option<u64>,
    /// Huellas cifradas: salt(16) || nonce(12) || ciphertext
    pub damage_log: Vec<Vec<u8>>,
}

impl Default for EstadoProteccion {
    fn default() -> Self {
        Self {
            intentos_fallidos: 0,
            conatus: 1.0,
            estructura_rota: false,
            enfriamiento_hasta_ms: None,
            damage_log: Vec::new(),
        }
    }
}

impl EstadoProteccion {
    pub fn nuevo() -> Self {
        Self::default()
    }

    /// Retardo sugerido en ms según el conatus actual
    pub fn retardo_ms(&self, politica: &PoliticaConatus) -> u64 {
        (politica.retardo_base_ms as f64 * self.conatus).round() as u64
    }
}

/// Material de clave maestra para cifrar el damage_log.
/// Debe residir fuera del token (memoria de proceso, HSM, etc.).
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct ClaveMaestraDanio {
    bytes: [u8; 32],
}

impl ClaveMaestraDanio {
    /// Genera una clave maestra aleatoria (solo para demos / tests)
    pub fn generar() -> Self {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        Self { bytes }
    }

    /// Importa desde bytes (el llamador debe zeroizar su copia)
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Derivación Argon2id → clave AES-256.
    /// Pública para que el almacén persistente (`persistencia`) derive
    /// su clave de cifrado de la misma clave maestra (con su propio
    /// salt guardado en disco); la huella del damage_log usa otro
    /// salt aleatorio por huella.
    pub fn derivar_clave_aes(&self, salt: &[u8]) -> Result<[u8; 32]> {
        // Parámetros moderados: balance seguridad/latencia en servidor
        let params = Params::new(19_456, 2, 1, Some(32))
            .map_err(|e| SelloError::Crypto(format!("Argon2 params: {e}")))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut out = [0u8; 32];
        argon2
            .hash_password_into(&self.bytes, salt, &mut out)
            .map_err(|e| SelloError::Crypto(format!("Argon2: {e}")))?;
        Ok(out)
    }
}

/// Cifra una huella de intento fallido con AES-256-GCM.
/// Formato almacenado: salt(16) || nonce(12) || ciphertext+tag
pub fn cifrar_huella(
    master: &ClaveMaestraDanio,
    attempt_no: u32,
    attempt_fingerprint: &[u8],
) -> Result<Vec<u8>> {
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

    let key_bytes = master.derivar_clave_aes(&salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key_bytes)
        .map_err(|e| SelloError::Crypto(format!("AES key: {e}")))?;
    // Zeroizar clave derivada de la pila lo antes posible
    let mut key_bytes = key_bytes;
    key_bytes.zeroize();

    let plaintext = serde_json::to_vec(&serde_json::json!({
        "t": SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        "attempt_no": attempt_no,
        "fp": hex::encode(attempt_fingerprint),
    }))?;

    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_ref())
        .map_err(|e| SelloError::Crypto(format!("AES-GCM encrypt: {e}")))?;

    let mut out = Vec::with_capacity(16 + 12 + ciphertext.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Descifra una huella (solo para auditoría del dueño con la clave maestra)
pub fn descifrar_huella(master: &ClaveMaestraDanio, blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < 16 + 12 + 16 {
        return Err(SelloError::Validacion(
            "Huella de daño demasiado corta".into(),
        ));
    }
    let salt = &blob[..16];
    let nonce_bytes = &blob[16..28];
    let ciphertext = &blob[28..];

    let key_bytes = master.derivar_clave_aes(salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key_bytes)
        .map_err(|e| SelloError::Crypto(format!("AES key: {e}")))?;
    let mut key_bytes = key_bytes;
    key_bytes.zeroize();

    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| SelloError::Crypto(format!("AES-GCM decrypt: {e}")))
}

/// Hash de un intento (vector de firma, evento_id, etc.) para la huella
pub fn fingerprint_intento(datos: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(datos);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Gestor de protección thread-safe
pub struct GestorProteccion {
    politica: PoliticaConatus,
    estado: Arc<RwLock<EstadoProteccion>>,
    /// Clave maestra opcional; si es None, las huellas no se cifran (solo tests)
    master: Option<ClaveMaestraDanio>,
}

impl GestorProteccion {
    pub fn nuevo(politica: PoliticaConatus, master: Option<ClaveMaestraDanio>) -> Self {
        Self {
            politica,
            estado: Arc::new(RwLock::new(EstadoProteccion::nuevo())),
            master,
        }
    }

    pub fn con_defaults() -> Self {
        Self::nuevo(
            PoliticaConatus::default(),
            Some(ClaveMaestraDanio::generar()),
        )
    }

    pub fn politica(&self) -> &PoliticaConatus {
        &self.politica
    }

    pub fn estado_snapshot(&self) -> EstadoProteccion {
        self.revisar_enfriamiento();
        self.estado.read().clone()
    }

    /// ¿Está la estructura en enfriamiento ahora mismo? Si el
    /// enfriamiento ya expiró, se recupera sola antes de responder.
    pub fn estructura_rota(&self) -> bool {
        self.revisar_enfriamiento();
        self.estado.read().estructura_rota
    }

    pub fn conatus(&self) -> f64 {
        self.estado.read().conatus
    }

    /// Milisegundos que quedan de enfriamiento (0 si no hay).
    pub fn enfriamiento_restante_ms(&self) -> u64 {
        self.revisar_enfriamiento();
        let estado = self.estado.read();
        match (estado.estructura_rota, estado.enfriamiento_hasta_ms) {
            (true, Some(hasta)) => hasta.saturating_sub(ahora_ms()),
            _ => 0,
        }
    }

    /// Si el enfriamiento expiró, recupera el estado sola (conatus
    /// 1.0, 0 fallos, fuera de enfriamiento). El damage_log se
    /// conserva como auditoría. No-Op si no hay enfriamiento o si
    /// aún no expiró. Se llama antes de cada lectura de estado y
    /// antes de cada intento de sellado.
    pub fn revisar_enfriamiento(&self) {
        let mut estado = self.estado.write();
        if !estado.estructura_rota {
            return;
        }
        let expirado = match estado.enfriamiento_hasta_ms {
            Some(hasta) => ahora_ms() >= hasta,
            // Sin instante guardado (estado viejo): no se puede saber
            // cuándo empezó; se recupera para no dejar un cerrojo sin
            // vencimiento heredado.
            None => true,
        };
        if expirado {
            estado.intentos_fallidos = 0;
            estado.conatus = 1.0;
            estado.estructura_rota = false;
            estado.enfriamiento_hasta_ms = None;
        }
    }

    /// Restaura un estado de protección persistido (cadena de
    /// conatus/damage_log tras un reinicio). Si el enfriamiento
    /// guardado ya expiró, se recupera en el acto.
    pub fn restaurar_estado(&self, estado: EstadoProteccion) {
        *self.estado.write() = estado;
        self.revisar_enfriamiento();
    }

    /// Registra un fallo: sube conatus, cifra huella y, al llegar al
    /// umbral, entra en enfriamiento temporal (nunca irreversible).
    /// Devuelve true si el enfriamiento acaba de empezar en esta
    /// llamada. Durante el enfriamiento los fallos no se cuentan ni
    /// alargan el enfriamiento: es una ventana fija, no un cerrojo
    /// que el atacante pueda extender fallando más.
    pub fn registrar_fallo(&self, attempt_fingerprint: &[u8]) -> Result<bool> {
        self.revisar_enfriamiento();
        let mut estado = self.estado.write();
        if estado.estructura_rota {
            return Ok(false);
        }

        estado.intentos_fallidos += 1;
        estado.conatus *= self.politica.factor_endurecimiento;

        if let Some(ref master) = self.master {
            let blob = cifrar_huella(master, estado.intentos_fallidos, attempt_fingerprint)?;
            estado.damage_log.push(blob);
        } else {
            // Sin clave maestra: almacenar solo el hash (no reversible a datos útiles)
            let fp = fingerprint_intento(attempt_fingerprint);
            estado.damage_log.push(fp.to_vec());
        }

        let rompio = estado.intentos_fallidos >= self.politica.umbral_ruptura;
        if rompio {
            estado.estructura_rota = true;
            estado.enfriamiento_hasta_ms =
                Some(ahora_ms().saturating_add(self.politica.enfriamiento_ms));
        }
        Ok(rompio)
    }

    /// Resetea el estado (solo para recuperación fuera de banda / tests)
    pub fn reset_recuperacion(&self) {
        let mut estado = self.estado.write();
        *estado = EstadoProteccion::nuevo();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_conatus_y_ruptura() {
        let politica = PoliticaConatus {
            umbral_ruptura: 3,
            factor_endurecimiento: 2.0,
            retardo_base_ms: 10,
            enfriamiento_ms: 60_000,
        };
        let gestor = GestorProteccion::nuevo(politica, Some(ClaveMaestraDanio::generar()));

        assert!(!gestor.estructura_rota());
        assert!((gestor.conatus() - 1.0).abs() < 1e-9);

        let fp = b"intento-1";
        assert!(!gestor.registrar_fallo(fp).unwrap());
        assert!((gestor.conatus() - 2.0).abs() < 1e-9);

        assert!(!gestor.registrar_fallo(fp).unwrap());
        assert!((gestor.conatus() - 4.0).abs() < 1e-9);

        assert!(gestor.registrar_fallo(fp).unwrap()); // 3er fallo -> enfriamiento
        assert!(gestor.estructura_rota());
        assert!(gestor.enfriamiento_restante_ms() > 0);
        // Durante el enfriamiento los fallos no cuentan ni lo alargan.
        assert!(!gestor.registrar_fallo(fp).unwrap());
        assert_eq!(gestor.estado_snapshot().intentos_fallidos, 3);
    }

    #[test]
    fn test_enfriamiento_se_recupera_solo() {
        // Decisión de Arturo (2026-12-06): un error transitorio no
        // debe envenenar el proceso hasta el reinicio. Tras expirar
        // el enfriamiento, el gestor vuelve solo a conatus 1.0.
        let politica = PoliticaConatus {
            umbral_ruptura: 2,
            factor_endurecimiento: 2.0,
            retardo_base_ms: 0,
            enfriamiento_ms: 50,
        };
        let gestor = GestorProteccion::nuevo(politica, Some(ClaveMaestraDanio::generar()));
        let fp = b"intento-1";
        assert!(!gestor.registrar_fallo(fp).unwrap());
        assert!(gestor.registrar_fallo(fp).unwrap());
        assert!(gestor.estructura_rota());
        std::thread::sleep(std::time::Duration::from_millis(80));
        assert!(!gestor.estructura_rota());
        assert!((gestor.conatus() - 1.0).abs() < 1e-9);
        assert_eq!(gestor.estado_snapshot().intentos_fallidos, 0);
        // Y vuelve a contar desde cero (no queda "marcado").
        assert!(!gestor.registrar_fallo(fp).unwrap());
        assert_eq!(gestor.estado_snapshot().intentos_fallidos, 1);
    }

    #[test]
    fn test_restaurar_estado_con_enfriamiento_expirado() {
        let politica = PoliticaConatus {
            umbral_ruptura: 2,
            factor_endurecimiento: 2.0,
            retardo_base_ms: 0,
            enfriamiento_ms: 30_000,
        };
        let gestor = GestorProteccion::nuevo(politica, None);
        let mut viejo = EstadoProteccion::nuevo();
        viejo.intentos_fallidos = 2;
        viejo.conatus = 4.0;
        viejo.estructura_rota = true;
        viejo.enfriamiento_hasta_ms = Some(1); // expirado hace años
        gestor.restaurar_estado(viejo);
        assert!(!gestor.estructura_rota());
        assert!((gestor.conatus() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn test_cifrar_descifrar_huella() {
        let master = ClaveMaestraDanio::generar();
        let fp = fingerprint_intento(b"datos-del-intento");
        let blob = cifrar_huella(&master, 1, &fp).unwrap();
        let plain = descifrar_huella(&master, &blob).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(v["attempt_no"], 1);
        assert!(!v["fp"].as_str().unwrap().is_empty());
    }

    #[test]
    fn test_descifrado_falla_con_clave_incorrecta() {
        let master = ClaveMaestraDanio::generar();
        let otra = ClaveMaestraDanio::generar();
        let blob = cifrar_huella(&master, 1, b"x").unwrap();
        assert!(descifrar_huella(&otra, &blob).is_err());
    }
}
