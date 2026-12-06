//! CSG Sello de Integridad — sidecar HTTP.
//!
//! Envoltura HTTP fina (solo std: `TcpListener` + parseo manual) sobre el
//! crate real `sello_integridad` (`NotarioProtegido` + `Firmante`,
//! Ed25519 + SHA3-256). Ninguna criptografía se reimplementa aquí: el
//! sellado y la verificación los hace el crate; este binario solo traduce
//! entre HTTP/JSON y las llamadas al crate.
//!
//! Contrato (el que espera `tdcp/src/protection/csg-client.ts`, alineado
//! con `tdcp/server/csg-sidecar/main.py`):
//!
//! * `GET  /healthz`   -> `{ ok, service, notario, estructura_rota, version }`
//! * `GET  /v1/status` -> `{ notario_name, notario_pub, firmante_pub,
//!                          chain_tip, conatus, estructura_rota,
//!                          intentos_fallidos, total_sellos }`
//! * `POST /v1/seal`   `{ content_base64, label?, attributes?,
//!                       proyecto_id?, evento_id? }`
//!   -> sello `csg.sello.v1` (campos del `Sello` del crate + `schema`,
//!   `label`, `attributes`, `notario_pub`, `developmentOnly`).
//! * `POST /v1/verify` `{ content_base64, sello }`
//!   -> `{ todo_valido, checks { content_digest_match, cuerpo_no_alterado,
//!        firma_notario_valida, aceptado }, hash_contenido, schema }`
//!
//! Configuración por entorno:
//!
//! * `CSG_HOST` (def. `127.0.0.1`), `CSG_PORT` (def. `8010`)
//! * `CSG_NOTARIO_NAME` (def. `CSG-Notario`)
//! * `CSG_PROJECTS` (def. `tdcp`): proyectos para los que el firmante
//!   interno está autorizado, separados por comas.
//! * `CSG_UMBRAL_RUPTURA` (def. `8`), `CSG_FACTOR_ENDURECIMIENTO`
//!   (def. `1.5`), `CSG_RETARDO_BASE_MS` (def. `50`),
//!   `CSG_ENFRIAMIENTO_MS` (def. `30000`): política de conatus del
//!   `NotarioProtegido` (mismos valores que el sidecar de referencia
//!   de TDCP, salvo el enfriamiento, que es temporal y se recupera solo).
//! * `CSG_API_TOKEN` / `CSG_API_TOKEN_FILE`: token para `/v1/*`
//!   (`Authorization: Bearer <token>`). Obligatorio si se escucha
//!   fuera de 127.0.0.1; en local sin token se genera uno efímero
//!   por sesión y se muestra solo al proceso lanzador (stderr).
//! * `CSG_CORS_ORIGIN`: orígenes permitidos, separados por comas.
//!   Sin él NO hay CORS (nada de `*` por defecto).
//! * `CSG_DATA_DIR` + `CSG_MASTER_KEY_HEX/_FILE`: persistencia
//!   cifrada (ver `secretos.rs`). Sin `CSG_DATA_DIR`, modo efímero
//!   explícito: nada se guarda en disco.
//!
//! Notas de seguridad / comportamiento:
//!
//! * Las claves del notario, del firmante y la maestra las configura
//!   el usuario por entorno (ver `secretos.rs`): sin ellas en modo
//!   real el sidecar no arranca. Los sellos siguen siendo
//!   verificables porque cada sello lleva su `notario_pub`.
//! * `label` y `attributes` son campos de sobre (envelope): se devuelven
//!   tal cual, NO forman parte del cuerpo firmado — igual que en el
//!   sidecar de referencia de TDCP.
//! * Reutilizar un `evento_id` ya sellado devuelve un sello rechazado
//!   (`aceptado: false`, `razon: "replay_detectado"`): es la protección
//!   anti-replay del crate. Sin `evento_id` el sidecar genera uno único.
//! * Un `proyecto_id` no autorizado devuelve un sello rechazado
//!   (`razon: "firmante_no_autorizado"`) y cuenta como fallo de conatus;
//!   tras `CSG_UMBRAL_RUPTURA` fallos la estructura entra en
//!   ENFRIAMIENTO temporal (`CSG_ENFRIAMIENTO_MS`, def. 30 s) y
//!   `/v1/seal` responde 503 con `retry_after_ms` hasta que expira;
//!   luego se recupera sola. Un error de validación (400) no cuenta
//!   como fallo de conatus y nunca envenena el proceso.
//! * `/healthz` no requiere token (sondeo de vida). Todo `/v1/*` sí.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sello_integridad::crypto::{sha3_256, to_hex};
use sello_integridad::{verificar_sello, Firmante, NotarioProtegido, PoliticaConatus, Sello};
use serde_json::{json, Value};

#[cfg(feature = "attest")]
mod attest;
mod b64;
#[cfg(feature = "attest")]
mod identidad_http;

const SCHEMA: &str = "csg.sello.v1";
/// Límite de cuerpo JSON aceptado (64 MiB).
const MAX_BODY: usize = 64 * 1024 * 1024;
/// Límite de cabeceras aceptadas (64 KiB).
const MAX_HEADERS: usize = 64 * 1024;

struct Config {
    host: String,
    port: u16,
    notario_name: String,
    proyectos: Vec<String>,
    politica: PoliticaConatus,
    /// Token HTTP para /v1/* (nunca vacío: explícito o efímero).
    api_token: String,
    /// true si el token se generó efímero para esta sesión.
    token_efimero: bool,
    /// Orígenes CORS permitidos (vacío = sin CORS).
    cors_origins: Vec<String>,
    /// Claves del usuario (o None en modo demo). Ver secretos.rs.
    secretos: sello_integridad::secretos::SecretosUsuario,
}

/// ¿Es una dirección de loopback? Solo en loopback se permite el
/// token efímero de sesión; fuera de ahí el token debe ser explícito.
fn es_loopback(host: &str) -> bool {
    matches!(
        host,
        "127.0.0.1" | "::1" | "[::1]" | "localhost" | "LOCALHOST"
    )
}

/// Token configurado por el usuario (`CSG_API_TOKEN_FILE` gana sobre
/// `CSG_API_TOKEN`). `None` si no hay ninguno (o está vacío).
fn leer_token_configurado() -> Option<String> {
    if let Ok(ruta) = std::env::var("CSG_API_TOKEN_FILE") {
        if let Ok(contenido) = std::fs::read_to_string(ruta.trim()) {
            let token = contenido
                .lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("")
                .trim()
                .to_string();
            if !token.is_empty() {
                return Some(token);
            }
        }
    }
    std::env::var("CSG_API_TOKEN")
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

/// Genera un token efímero de sesión (32 bytes de /dev/urandom, en
/// hex). Solo existe en memoria: se pierde al parar el proceso y
/// nunca se guarda en disco. Sale con código 2 si no hay aleatoriedad
/// del sistema disponible (no se inventa un token débil).
#[cfg(unix)]
fn generar_token_efimero() -> String {
    use std::io::Read;
    let mut bytes = [0u8; 32];
    match std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes)) {
        Ok(()) => to_hex(&bytes),
        Err(e) => {
            eprintln!("[CSG] no se pudo generar el token efímero (/dev/urandom: {e}); configura CSG_API_TOKEN.");
            std::process::exit(2);
        }
    }
}

#[cfg(not(unix))]
fn generar_token_efimero() -> String {
    eprintln!("[CSG] sin CSG_API_TOKEN no se puede generar token efímero en este sistema; configura CSG_API_TOKEN.");
    std::process::exit(2);
}

/// Resuelve el token HTTP según la decisión de Arturo (2026-12-06):
/// * Token explícito (`CSG_API_TOKEN` / `_FILE`) -> se usa tal cual.
/// * Sin token y host local -> token efímero por sesión, mostrado
///   SOLO al proceso lanzador por stderr (nunca en disco ni en logs
///   de respuestas).
/// * Sin token y host no local -> no arrancar.
fn resolver_token(host: &str) -> (String, bool) {
    if let Some(token) = leer_token_configurado() {
        return (token, false);
    }
    if es_loopback(host) {
        let token = generar_token_efimero();
        eprintln!(
            "[CSG] sin CSG_API_TOKEN y host local: token efímero de esta sesión, solo para el proceso lanzador: {token}"
        );
        eprintln!("[CSG] usar como cabecera: Authorization: Bearer {token}");
        return (token, true);
    }
    eprintln!(
        "[CSG] seguridad: el sidecar escucha en {host} (no local) sin CSG_API_TOKEN. \
         Configura CSG_API_TOKEN o CSG_API_TOKEN_FILE, o escucha en 127.0.0.1 \
         para un token efímero de sesión."
    );
    std::process::exit(2);
}

/// Comparación en tiempo constante (sin salida anticipada por el
/// primer byte distinto). El token se espera como `Bearer <token>`.
fn token_valido(cabecera: &str, esperado: &str) -> bool {
    let token = cabecera
        .strip_prefix("Bearer ")
        .or_else(|| cabecera.strip_prefix("bearer "))
        .unwrap_or("");
    if token.len() != esperado.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in token.as_bytes().iter().zip(esperado.as_bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

impl Config {
    fn from_env() -> Self {
        let secretos =
            sello_integridad::secretos::SecretosUsuario::desde_entorno().unwrap_or_else(|e| {
                eprintln!("[CSG] secretos: {e}");
                std::process::exit(2);
            });
        // En modo real no se inventa identidad: sin claves configuradas
        // el sidecar no arranca. Antes, `Estado::nuevo` generaba claves
        // efímeras en silencio y la identidad cambiaba en cada arranque.
        if secretos.modo == sello_integridad::secretos::ModoSecretos::Real
            && (secretos.notario.is_none() || secretos.firmante.is_none())
        {
            eprintln!(
                "[CSG] secretos: en modo real faltan claves. Configura \
                 CSG_NOTARIO_KEY_HEX/_FILE y CSG_FIRMANTE_KEY_HEX/_FILE \
                 (ver CONFIGURACION.md), o arranca con CSG_MODO=demo \
                 para pruebas con claves efímeras."
            );
            std::process::exit(2);
        }
        // Persistencia cifrada: CSG_DATA_DIR exige clave maestra. Sin
        // ella no se arranca con persistencia (nunca se guarda el
        // estado — cadena, conatus, damage_log — sin cifrar por
        // omisión). Quitar CSG_DATA_DIR = modo efímero explícito.
        if secretos.data_dir.is_some() && secretos.master.is_none() {
            eprintln!(
                "[CSG] secretos: CSG_DATA_DIR exige CSG_MASTER_KEY_HEX/_FILE. \
                 El estado persistido se cifra con la clave maestra; sin ella, \
                 quita CSG_DATA_DIR para modo efímero."
            );
            std::process::exit(2);
        }
        let host = std::env::var("CSG_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
        let (api_token, token_efimero) = resolver_token(&host);
        let politica = PoliticaConatus {
            umbral_ruptura: env_u32("CSG_UMBRAL_RUPTURA", 8),
            factor_endurecimiento: env_f64("CSG_FACTOR_ENDURECIMIENTO", 1.5),
            retardo_base_ms: env_u64("CSG_RETARDO_BASE_MS", 50),
            enfriamiento_ms: env_u64("CSG_ENFRIAMIENTO_MS", 30_000),
        };
        let proyectos = std::env::var("CSG_PROJECTS")
            .unwrap_or_else(|_| "tdcp".to_string())
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>();
        let cors_origins = std::env::var("CSG_CORS_ORIGIN")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>();
        Self {
            host,
            port: env_u16("CSG_PORT", 8010),
            notario_name: std::env::var("CSG_NOTARIO_NAME")
                .unwrap_or_else(|_| "CSG-Notario".to_string()),
            proyectos: if proyectos.is_empty() {
                vec!["tdcp".to_string()]
            } else {
                proyectos
            },
            politica,
            api_token,
            token_efimero,
            cors_origins,
            secretos,
        }
    }
}

fn env_u16(key: &str, def: u16) -> u16 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(def)
}
fn env_u32(key: &str, def: u32) -> u32 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(def)
}
fn env_u64(key: &str, def: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(def)
}
fn env_f64(key: &str, def: f64) -> f64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(def)
}

/// Estado compartido del sidecar: el notario protegido y el firmante
/// interno son los del crate; nada más.
struct Estado {
    notario: NotarioProtegido,
    firmante: Firmante,
    nombre: String,
    contador: AtomicU64,
    /// Token HTTP para /v1/* (explícito o efímero de sesión).
    api_token: String,
    /// Orígenes CORS permitidos (vacío = sin CORS).
    cors_origins: Vec<String>,
    /// Almacén cifrado de la cadena en disco (solo si CSG_DATA_DIR).
    almacen:
        Option<std::sync::Arc<std::sync::Mutex<sello_integridad::persistencia::AlmacenSellos>>>,
    /// Serializa sellar+persistir para que el índice y el hash anterior
    /// de la cadena en disco no se puedan intercalar entre dos hilos.
    sello_lock: std::sync::Arc<std::sync::Mutex<()>>,
}

impl Estado {
    fn nuevo(cfg: &mut Config) -> Self {
        let notario_clave = cfg.secretos.notario.take();
        let firmante_clave = cfg.secretos.firmante.take();
        let data_dir = cfg.secretos.data_dir.clone();

        // Persistencia (decisión de Arturo, 2026-12-06): con
        // CSG_DATA_DIR el estado se guarda CIFRADO (cadena, anti-replay,
        // autorizados, conatus y damage_log) y se restaura al reiniciar.
        // Sin CSG_DATA_DIR, modo efímero explícito: nada se escribe en
        // disco y todo se pierde al reiniciar. Nunca hay escritura
        // silenciosa e insegura por omisión.
        if data_dir.is_none() {
            eprintln!(
                "[CSG] CSG_DATA_DIR no configurado: modo efímero explícito. \
                 Cadena, anti-replay, conatus y damage_log viven solo en memoria \
                 y se pierden al reiniciar. Para persistencia cifrada, configura \
                 CSG_DATA_DIR + CSG_MASTER_KEY_HEX/_FILE."
            );
        }
        let almacen = match &data_dir {
            Some(dir) => {
                // La clave maestra es obligatoria con CSG_DATA_DIR
                // (se comprueba en Config::from_env).
                let master = cfg.secretos.master.as_ref().unwrap();
                let a = sello_integridad::persistencia::AlmacenSellos::abrir_cifrado(dir, master)
                    .unwrap_or_else(|e| {
                        eprintln!("[CSG] no se pudo abrir CSG_DATA_DIR {}: {e}", dir.display());
                        std::process::exit(2);
                    });
                Some(std::sync::Arc::new(std::sync::Mutex::new(a)))
            }
            None => None,
        };
        // Estado de protección guardado (conatus / enfriamiento /
        // damage_log), si lo hay. Si el enfriamiento guardado ya
        // expiró, `restaurar_proteccion` recupera en el acto.
        let proteccion_guardada = match &almacen {
            Some(a) => {
                let g = a.lock().unwrap_or_else(|e| e.into_inner());
                g.cargar_proteccion().unwrap_or_else(|e| {
                    eprintln!(
                        "[CSG] estado de protección guardado ilegible en {}: {e}",
                        data_dir.as_ref().unwrap().display()
                    );
                    std::process::exit(2);
                })
            }
            None => None,
        };
        // La cadena solo se restaura si la clave del notario estaba
        // configurada: con clave efímera (demo) la cadena anterior
        // pertenece a otra identidad y restaurarla mezclaría cadenas.
        let (sellos, autorizados) = match &almacen {
            Some(a) if notario_clave.is_some() => {
                let g = a.lock().unwrap_or_else(|e| e.into_inner());
                let sellos = g.cargar_todos().unwrap_or_else(|e| {
                    eprintln!(
                        "[CSG] cadena guardada ilegible en {}: {e}",
                        data_dir.as_ref().unwrap().display()
                    );
                    std::process::exit(2);
                });
                let autorizados = g.cargar_autorizados().unwrap_or_else(|e| {
                    eprintln!(
                        "[CSG] autorizaciones guardadas ilegibles en {}: {e}",
                        data_dir.as_ref().unwrap().display()
                    );
                    std::process::exit(2);
                });
                (sellos, autorizados)
            }
            Some(_) => {
                eprintln!(
                    "[CSG] CSG_DATA_DIR configurado pero sin clave de notario: \
                     la cadena guardada no se restaura (modo demo, identidad efímera)."
                );
                (Vec::new(), std::collections::HashMap::new())
            }
            None => (Vec::new(), std::collections::HashMap::new()),
        };

        // La clave maestra se mueve al notario (damage_log) solo
        // después de abrir el almacén, que la usó por referencia.
        let master = cfg.secretos.master.take();
        let notario = match notario_clave {
            Some(clave) => {
                let pub_hex = clave.clave_publica_hex();
                if !sellos.is_empty() {
                    // La cadena restaurada debe ser de ESTE notario:
                    // si no, se estaría continuando la cadena de otro
                    // notario con otra identidad (R-11).
                    for sello in &sellos {
                        let valido = matches!(
                            verificar_sello(sello, &pub_hex, None),
                            Ok(r) if r.checks.firma_notario_valida
                        );
                        if !valido {
                            eprintln!(
                                "[CSG] la cadena guardada no corresponde a la clave \
                                 de notario configurada; revisa CSG_DATA_DIR y \
                                 CSG_NOTARIO_KEY_HEX/_FILE."
                            );
                            std::process::exit(2);
                        }
                    }
                    NotarioProtegido::desde_clave_y_estado(
                        cfg.notario_name.clone(),
                        clave,
                        cfg.politica.clone(),
                        master,
                        sellos,
                        autorizados,
                    )
                } else {
                    NotarioProtegido::desde_clave(
                        cfg.notario_name.clone(),
                        clave,
                        cfg.politica.clone(),
                        master,
                    )
                }
            }
            None => NotarioProtegido::con_politica(
                cfg.notario_name.clone(),
                cfg.politica.clone(),
                master,
            ),
        };
        // Restaurar conatus / enfriamiento / damage_log guardados.
        if let Some(proteccion) = proteccion_guardada {
            notario.restaurar_proteccion(proteccion);
        }
        let firmante = match firmante_clave {
            Some(clave) => Firmante::desde_clave("csg-sidecar", clave),
            None => Firmante::generar("csg-sidecar"),
        };
        for proyecto in &cfg.proyectos {
            notario.registrar_firmante_autorizado(proyecto, firmante.clave_publica_hex());
        }
        if let Some(a) = &almacen {
            let g = a.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = g.guardar_autorizados(&notario.autorizados_snapshot()) {
                eprintln!("[CSG] no se pudieron guardar las autorizaciones: {e}");
            }
        }
        Self {
            notario,
            firmante,
            nombre: cfg.notario_name.clone(),
            contador: AtomicU64::new(0),
            api_token: cfg.api_token.clone(),
            cors_origins: cfg.cors_origins.clone(),
            almacen,
            sello_lock: std::sync::Arc::new(std::sync::Mutex::new(())),
        }
    }

    fn generar_evento_id(&self) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let n = self.contador.fetch_add(1, Ordering::Relaxed);
        format!("evt-{nanos:x}-{n:x}")
    }
}

fn main() {
    let mut cfg = Config::from_env();
    let estado = Arc::new(Estado::nuevo(&mut cfg));
    let listener = TcpListener::bind((cfg.host.as_str(), cfg.port)).unwrap_or_else(|e| {
        eprintln!(
            "[CSG] no se pudo escuchar en {}:{}: {e}",
            cfg.host, cfg.port
        );
        std::process::exit(1);
    });
    // Un hilo por conexión sin límite agota hilos/memoria.
    let en_curso = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    eprintln!(
        "[CSG] Notario={} pub={}…",
        estado.nombre,
        &estado.notario.clave_publica_hex()[..16]
    );
    eprintln!(
        "[CSG] Firmante interno pub={}… proyectos={:?}",
        &estado.firmante.clave_publica_hex()[..16],
        cfg.proyectos
    );
    eprintln!(
        "[CSG] Autenticación /v1/*: token {} (el token en sí nunca se registra).",
        if cfg.token_efimero {
            "efímero de sesión"
        } else {
            "explícito (CSG_API_TOKEN)"
        }
    );
    if cfg.cors_origins.is_empty() {
        eprintln!(
            "[CSG] CORS: sin CORS por defecto (configura CSG_CORS_ORIGIN para permitir orígenes)."
        );
    } else {
        eprintln!("[CSG] CORS: orígenes permitidos: {:?}", cfg.cors_origins);
    }
    eprintln!("[CSG] Escuchando en http://{}:{}", cfg.host, cfg.port);
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let estado = Arc::clone(&estado);
                if en_curso.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 32 {
                    en_curso.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    eprintln!("[CSG] conexión rechazada: límite de 32 concurrentes");
                    continue;
                }
                let en_curso2 = Arc::clone(&en_curso);
                std::thread::spawn(move || {
                    atender(stream, &estado);
                    en_curso2.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                });
            }
            Err(e) => eprintln!("[CSG] error al aceptar conexión: {e}"),
        }
    }
}

fn atender(mut stream: TcpStream, estado: &Arc<Estado>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let (status, cuerpo, origen) = match leer_peticion(&mut stream) {
        Ok((metodo, ruta, body, auth, origen)) => {
            let r = enrutar(estado, &metodo, &ruta, body.as_deref(), auth.as_deref());
            eprintln!("[CSG] {} {} -> {}", metodo, ruta, r.0);
            (r.0, r.1, origen)
        }
        Err((status, msg)) => {
            eprintln!("[CSG] petición inválida -> {status} {msg}");
            (status, json!({ "error": msg }), None)
        }
    };
    let _ = escribir_respuesta(
        &mut stream,
        status,
        &cuerpo,
        origen.as_deref(),
        &estado.cors_origins,
    );
}

/// Resultado de leer una petición: `(método, ruta, cuerpo,
/// authorization, origin)` o `(código HTTP, mensaje de error)`.
type PeticionHttp = Result<
    (
        String,
        String,
        Option<Vec<u8>>,
        Option<String>,
        Option<String>,
    ),
    (u16, String),
>;

/// Lee una petición HTTP/1.x: línea de petición, cabeceras y cuerpo
/// según `Content-Length`. Devuelve `(método, ruta, cuerpo)`.
fn leer_peticion(stream: &mut TcpStream) -> PeticionHttp {
    let mut lector = BufReader::new(stream.try_clone().map_err(|e| (400, e.to_string()))?);
    let mut linea = String::new();
    lector
        .read_line(&mut linea)
        .map_err(|e| (400, format!("no se pudo leer la petición: {e}")))?;
    if linea.trim().is_empty() {
        return Err((400, "petición vacía".to_string()));
    }
    let partes: Vec<&str> = linea.split_whitespace().collect();
    if partes.len() < 2 {
        return Err((400, "línea de petición inválida".to_string()));
    }
    let metodo = partes[0].to_string();
    let ruta = partes[1].split('?').next().unwrap_or("/").to_string();

    let mut content_length: usize = 0;
    let mut expect_continue = false;
    let mut authorization: Option<String> = None;
    let mut origin: Option<String> = None;
    let mut leidas = 0usize;
    loop {
        let mut cab = String::new();
        lector
            .read_line(&mut cab)
            .map_err(|e| (400, format!("no se pudieron leer cabeceras: {e}")))?;
        leidas += cab.len();
        if leidas > MAX_HEADERS {
            return Err((431, "cabeceras demasiado grandes".to_string()));
        }
        let cab = cab.trim_end();
        if cab.is_empty() {
            break;
        }
        if let Some((k, v)) = cab.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => {
                    content_length = v
                        .trim()
                        .parse()
                        .map_err(|_| (400, "Content-Length inválido".to_string()))?;
                }
                "expect" if v.trim().eq_ignore_ascii_case("100-continue") => {
                    expect_continue = true;
                }
                "authorization" => {
                    authorization = Some(v.trim().to_string());
                }
                "origin" => {
                    origin = Some(v.trim().to_string());
                }
                _ => {}
            }
        }
    }
    if content_length > MAX_BODY {
        return Err((413, "cuerpo demasiado grande".to_string()));
    }
    if expect_continue {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    let cuerpo = if content_length > 0 {
        let mut buf = vec![0u8; content_length];
        lector
            .read_exact(&mut buf)
            .map_err(|e| (400, format!("no se pudo leer el cuerpo: {e}")))?;
        Some(buf)
    } else {
        None
    };
    Ok((metodo, ruta, cuerpo, authorization, origin))
}

fn escribir_respuesta(
    stream: &mut TcpStream,
    status: u16,
    cuerpo: &Value,
    origin: Option<&str>,
    cors_origins: &[String],
) -> std::io::Result<()> {
    let datos =
        serde_json::to_string(cuerpo).unwrap_or_else(|_| "{\"error\":\"serialize\"}".into());
    let razon = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "OK",
    };
    let mut resp = format!(
        "HTTP/1.1 {status} {razon}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        datos.len()
    );
    // CORS (decisión de Arturo, 2026-12-06): SIN CORS por defecto.
    // Solo se responde al Origin si está explícito en CSG_CORS_ORIGIN
    // (comparación exacta, sin comodines). Nunca `*`.
    if let Some(origen) = origin {
        if cors_origins.iter().any(|o| o == origen) {
            resp.push_str(&format!(
                "Access-Control-Allow-Origin: {origen}\r\nVary: Origin\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization\r\n"
            ));
        }
    }
    resp.push_str("Connection: close\r\n\r\n");
    resp.push_str(&datos);
    stream.write_all(resp.as_bytes())
}

fn enrutar(
    estado: &Arc<Estado>,
    metodo: &str,
    ruta: &str,
    body: Option<&[u8]>,
    authorization: Option<&str>,
) -> (u16, Value) {
    if metodo == "OPTIONS" {
        return (204, json!({}));
    }
    // Autenticación (decisión de Arturo, 2026-12-06): todo /v1/*
    // exige `Authorization: Bearer <CSG_API_TOKEN>`. /healthz queda
    // abierto como sondeo de vida. Sin token o con token distinto:
    // 401, sin revelar si el token existe.
    if ruta.starts_with("/v1/") {
        let autorizado = authorization
            .map(|h| token_valido(h, &estado.api_token))
            .unwrap_or(false);
        if !autorizado {
            return (
                401,
                json!({ "error": "se requiere Authorization: Bearer <CSG_API_TOKEN>" }),
            );
        }
    }
    match (metodo, ruta) {
        ("GET", "/healthz") => {
            let prot = estado.notario.estado_proteccion();
            (
                200,
                json!({
                    "ok": true,
                    "service": "csg-sello-sidecar",
                    "notario": estado.nombre,
                    "estructura_rota": prot.estructura_rota,
                    "enfriamiento_ms": estado.notario.enfriamiento_restante_ms(),
                    "version": env!("CARGO_PKG_VERSION"),
                }),
            )
        }
        ("GET", "/v1/status") => {
            let prot = estado.notario.estado_proteccion();
            (
                200,
                json!({
                    "notario_name": estado.nombre,
                    "notario_pub": estado.notario.clave_publica_hex(),
                    "firmante_pub": estado.firmante.clave_publica_hex(),
                    "chain_tip": estado.notario.ultimo_hash(),
                    "conatus": prot.conatus,
                    "estructura_rota": prot.estructura_rota,
                    "enfriamiento_ms": estado.notario.enfriamiento_restante_ms(),
                    "intentos_fallidos": prot.intentos_fallidos,
                    "total_sellos": estado.notario.sellos().len(),
                }),
            )
        }
        ("POST", "/v1/seal") => sellar(estado, body),
        ("POST", "/v1/verify") => verificar(estado, body),
        #[cfg(feature = "attest")]
        ("POST", "/v1/attest/orcid") => attest::attest_orcid(estado, body),
        #[cfg(feature = "attest")]
        ("POST", "/v1/attest/arxiv") => attest::attest_arxiv(estado, body),
        #[cfg(feature = "attest")]
        ("POST", "/v1/seal-attributed") => sellar_atribuido(estado, body),
        _ => (404, json!({ "error": "not found" })),
    }
}

fn parse_json_body(body: Option<&[u8]>) -> Result<Value, (u16, Value)> {
    let raw = body.unwrap_or(b"{}");
    serde_json::from_slice(raw).map_err(|_| (400, json!({ "error": "invalid JSON" })))
}

fn contenido_base64(body: &Value) -> Result<Vec<u8>, (u16, Value)> {
    match body.get("content_base64").and_then(|v| v.as_str()) {
        Some(s) if !s.is_empty() => b64::decode(s).map_err(|e| {
            (
                400,
                json!({ "error": format!("invalid content_base64: {e}") }),
            )
        }),
        _ => Err((400, json!({ "error": "content_base64 required" }))),
    }
}

/// Guarda un sello emitido en disco (solo si CSG_DATA_DIR está puesto).
/// Se llama con el candado de sellado tomado, así que el índice y el
/// hash anterior no se pueden intercalar con otro sellado. Si falla,
/// se registra y el sello se devuelve igualmente: el cliente ya lo
/// tiene y la cadena en memoria sigue siendo la de referencia.
fn persistir_sello(estado: &Estado, sello: &Sello) {
    let Some(almacen) = &estado.almacen else {
        return;
    };
    let g = almacen.lock().unwrap_or_else(|e| e.into_inner());
    let indice = match g.len() {
        Ok(n) => n as u64,
        Err(e) => {
            eprintln!("[CSG] no se pudo persistir el sello: {e}");
            return;
        }
    };
    let hash_anterior = match g.ultimo_hash() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("[CSG] no se pudo persistir el sello: {e}");
            return;
        }
    };
    if let Err(e) = g.guardar(sello, indice, &hash_anterior) {
        eprintln!("[CSG] no se pudo persistir el sello: {e}");
    }
}

/// Guarda el estado de protección (conatus / enfriamiento /
/// damage_log) tras un intento de sellado, solo si CSG_DATA_DIR.
/// Si falla, se registra y se sigue: la cadena en memoria sigue
/// siendo la de referencia.
fn persistir_proteccion(estado: &Estado) {
    let Some(almacen) = &estado.almacen else {
        return;
    };
    let g = almacen.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = g.guardar_proteccion(&estado.notario.estado_proteccion()) {
        eprintln!("[CSG] no se pudo persistir el estado de protección: {e}");
    }
}

/// Si la estructura está en enfriamiento temporal, responde 503 con
/// el tiempo restante. `None` = se puede sellar.
fn enfriamiento_activo(estado: &Estado) -> Option<(u16, Value)> {
    let restante = estado.notario.enfriamiento_restante_ms();
    if restante > 0 {
        Some((
            503,
            json!({
                "error": "estructura en enfriamiento temporal por exceso de intentos fallidos; se recupera sola al expirar",
                "retry_after_ms": restante,
            }),
        ))
    } else {
        None
    }
}

/// POST /v1/seal — sella con el `NotarioProtegido` del crate.
fn sellar(estado: &Arc<Estado>, body: Option<&[u8]>) -> (u16, Value) {
    // Serializa sellar+persistir con la cadena en disco.
    let _guardia_sello = estado.sello_lock.lock().unwrap_or_else(|e| e.into_inner());
    let body = match parse_json_body(body) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let contenido = match contenido_base64(&body) {
        Ok(c) => c,
        Err(e) => return e,
    };
    // Los errores de validación (400 de arriba) no llegan aquí y no
    // cuentan como fallo de conatus: nunca envenenan el proceso.
    if let Some(resp) = enfriamiento_activo(estado) {
        return resp;
    }
    let label = body
        .get("label")
        .and_then(|v| v.as_str())
        .unwrap_or("tdcp-integrity");
    let attributes = body
        .get("attributes")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let proyecto_id = body
        .get("proyecto_id")
        .and_then(|v| v.as_str())
        .unwrap_or("tdcp");
    let evento_id = match body.get("evento_id").and_then(|v| v.as_str()) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => estado.generar_evento_id(),
    };

    // El firmante interno del sidecar crea y firma el evento con el
    // contenido real; el notario lo sella (o lo rechaza con razón).
    let (evento, firma) =
        match estado
            .firmante
            .crear_evento_archivo(&contenido, proyecto_id, Some(evento_id))
        {
            Ok(p) => p,
            Err(e) => return (500, json!({ "error": format!("crear evento: {e}") })),
        };
    match estado
        .notario
        .sellar_archivo(&evento, &firma, &estado.firmante.clave_publica())
    {
        Ok(sello) => {
            persistir_sello(estado, &sello);
            persistir_proteccion(estado);
            // Sobre (envelope) csg.sello.v1: el Sello del crate más los
            // campos que lee el cliente TDCP. label/attributes NO se
            // firman (igual que en el sidecar de referencia de TDCP).
            let mut out =
                serde_json::to_value(&sello).unwrap_or_else(|_| json!({ "error": "serialize" }));
            if let Some(obj) = out.as_object_mut() {
                obj.insert("schema".to_string(), json!(SCHEMA));
                obj.insert("label".to_string(), json!(label));
                obj.insert("attributes".to_string(), attributes);
                obj.insert(
                    "notario_pub".to_string(),
                    json!(estado.notario.clave_publica_hex()),
                );
                obj.insert("developmentOnly".to_string(), json!(false));
            }
            (200, out)
        }
        Err(e) => {
            enfriamiento_activo(estado).unwrap_or_else(|| (503, json!({ "error": format!("{e}") })))
        }
    }
}

/// POST /v1/verify — verifica con `verificar_sello` del crate.
fn verificar(estado: &Arc<Estado>, body: Option<&[u8]>) -> (u16, Value) {
    let body = match parse_json_body(body) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let contenido = match contenido_base64(&body) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let sello_val = match body.get("sello") {
        Some(v) if v.is_object() => v.clone(),
        _ => return (400, json!({ "error": "content_base64 and sello required" })),
    };
    let sello: Sello = match serde_json::from_value(sello_val.clone()) {
        Ok(s) => s,
        Err(e) => return (400, json!({ "error": format!("sello inválido: {e}") })),
    };

    let hash_contenido = to_hex(&sha3_256(&contenido));
    let content_digest_match = hash_contenido == sello.hash_contenido;

    // La clave del notario es SIEMPRE la de este proceso (la configurada
    // por el usuario). Antes se usaba la que traía el propio sello:
    // cualquiera podía crear su propio notario, firmar un sello falso
    // con él y que `/v1/verify` dijera todo_valido=true. Para verificar
    // sellos de OTRO notario, usar la librería con la clave pública de
    // confianza, o CSG_PERMITIR_OTRO_NOTARIO=1, solo explícito.
    let notario_pub = if std::env::var("CSG_PERMITIR_OTRO_NOTARIO").as_deref() == Ok("1") {
        sello_val
            .get("notario_pub")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| estado.notario.clave_publica_hex())
    } else {
        estado.notario.clave_publica_hex()
    };
    let reporte = match verificar_sello(&sello, &notario_pub, None) {
        Ok(r) => r,
        Err(e) => return (500, json!({ "error": format!("verificar sello: {e}") })),
    };

    let todo_valido = content_digest_match
        && reporte.checks.cuerpo_no_alterado
        && reporte.checks.firma_notario_valida
        && sello.aceptado;
    (
        200,
        json!({
            "todo_valido": todo_valido,
            "checks": {
                "content_digest_match": content_digest_match,
                "cuerpo_no_alterado": reporte.checks.cuerpo_no_alterado,
                "firma_notario_valida": reporte.checks.firma_notario_valida,
                "aceptado": sello.aceptado,
            },
            "hash_contenido": hash_contenido,
            "schema": sello_val.get("schema").and_then(|v| v.as_str()).unwrap_or(SCHEMA),
        }),
    )
}

/// POST /v1/seal-attributed — como /v1/seal, con atribución verificada.
/// Orden crítico: construir Evento -> aplicar atribución -> firmar ->
/// sellar. Si la atribución se añadiera después de firmar, no quedaría
/// cubierta por la firma del firmante.
#[cfg(feature = "attest")]
fn sellar_atribuido(estado: &Estado, body: Option<&[u8]>) -> (u16, Value) {
    let body = match parse_json_body(body) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let contenido = match contenido_base64(&body) {
        Ok(c) => c,
        Err(e) => return e,
    };
    // Fallar rápido en enfriamiento, antes de llamar a ORCID/arXiv.
    if let Some(resp) = enfriamiento_activo(estado) {
        return resp;
    }
    let atribucion = match attest::verificar_atribucion(&body) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let proyecto_id = body
        .get("proyecto_id")
        .and_then(|v| v.as_str())
        .unwrap_or("csg");
    let evento_id = match body.get("evento_id").and_then(|v| v.as_str()) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => estado.generar_evento_id(),
    };
    let hash_contenido = to_hex(&sha3_256(&contenido));
    let evento = sello_integridad::evento::Evento::nuevo(
        evento_id,
        hash_contenido,
        sello_integridad::evento::TipoEvento::Archivo,
        proyecto_id,
    );
    let evento = atribucion.aplicar_a_evento(evento);
    let firma = match estado.firmante.firmar_evento(&evento) {
        Ok(f) => f,
        Err(e) => return (500, json!({ "error": format!("firmar evento: {e}") })),
    };
    // Serializa sellar+persistir con la cadena en disco (igual que /v1/seal).
    let _guardia_sello = estado.sello_lock.lock().unwrap_or_else(|e| e.into_inner());
    match estado
        .notario
        .sellar_archivo(&evento, &firma, &estado.firmante.clave_publica())
    {
        Ok(sello) => {
            persistir_sello(estado, &sello);
            persistir_proteccion(estado);
            let mut out =
                serde_json::to_value(&sello).unwrap_or_else(|_| json!({ "error": "serialize" }));
            if let Some(obj) = out.as_object_mut() {
                obj.insert("schema".to_string(), json!(SCHEMA));
                obj.insert(
                    "label".to_string(),
                    json!(body
                        .get("label")
                        .and_then(|v| v.as_str())
                        .unwrap_or("csg-integrity")),
                );
                obj.insert(
                    "attributes".to_string(),
                    body.get("attributes")
                        .filter(|v| v.is_object())
                        .cloned()
                        .unwrap_or_else(|| json!({})),
                );
                obj.insert(
                    "notario_pub".to_string(),
                    json!(estado.notario.clave_publica_hex()),
                );
                obj.insert("developmentOnly".to_string(), json!(false));
            }
            (200, out)
        }
        Err(e) => {
            enfriamiento_activo(estado).unwrap_or_else(|| (503, json!({ "error": format!("{e}") })))
        }
    }
}
