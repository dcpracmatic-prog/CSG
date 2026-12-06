//! Test de integración: levanta el sidecar real y hace seal -> verify.
//!
//! Usa solo std + serde_json + el crate `sello_integridad` (para el hash
//! SHA3-256 y la verificación independiente del sello).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use sello_integridad::crypto::{sha3_256, to_hex};
use sello_integridad::{verificar_sello, Sello};

#[path = "../src/b64.rs"]
mod b64;

const CONTENIDO: &[u8] = b"contenido de prueba CSG - seal/verify";
/// Token de prueba para los tests (CSG_API_TOKEN explícito).
const TOKEN_PRUEBA: &str = "token-test-123";

fn puerto_libre() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn levantar(puerto: u16) -> Child {
    levantar_con_env(puerto, &[])
}

fn levantar_con_env(puerto: u16, extras: &[(&str, &str)]) -> Child {
    let bin = env!("CARGO_BIN_EXE_csg-sidecar");
    let mut cmd = Command::new(bin);
    cmd.env("CSG_HOST", "127.0.0.1")
        .env("CSG_PORT", puerto.to_string())
        .env("CSG_NOTARIO_NAME", "Test-Notario")
        .env("CSG_RETARDO_BASE_MS", "0")
        .env("CSG_API_TOKEN", TOKEN_PRUEBA)
        // Sin claves configuradas, en modo real el sidecar no arranca
        // (código 2): los tests usan modo demo, con claves efímeras.
        .env("CSG_MODO", "demo")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    for (k, v) in extras {
        cmd.env(k, v);
    }
    cmd.spawn().expect("no se pudo lanzar csg-sidecar")
}

/// Petición HTTP/1.1 mínima sobre TcpStream.
/// Devuelve (status, cabeceras, cuerpo JSON).
fn http_ext(
    metodo: &str,
    puerto: u16,
    ruta: &str,
    body: Option<&serde_json::Value>,
    token: Option<&str>,
    origin: Option<&str>,
) -> (u16, String, serde_json::Value) {
    let mut stream = TcpStream::connect(("127.0.0.1", puerto)).expect("conectar al sidecar");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let cuerpo = body.map(|b| b.to_string()).unwrap_or_default();
    let mut peticion = format!(
        "{metodo} {ruta} HTTP/1.1\r\nHost: 127.0.0.1:{puerto}\r\nContent-Type: application/json\r\n"
    );
    if let Some(t) = token {
        peticion.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if let Some(o) = origin {
        peticion.push_str(&format!("Origin: {o}\r\n"));
    }
    peticion.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n{cuerpo}",
        cuerpo.len()
    ));
    stream.write_all(peticion.as_bytes()).unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();
    let texto = String::from_utf8_lossy(&resp);
    let status: u16 = texto
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status en la respuesta");
    let (cabeceras, json_txt) = match texto.split_once("\r\n\r\n") {
        Some((c, j)) => (c.to_string(), j),
        None => (texto.to_string(), "{}"),
    };
    let valor: serde_json::Value =
        serde_json::from_str(json_txt).expect("cuerpo JSON en la respuesta");
    (status, cabeceras, valor)
}

/// Petición con el token de prueba. Devuelve (status, cuerpo JSON).
fn http(
    metodo: &str,
    puerto: u16,
    ruta: &str,
    body: Option<&serde_json::Value>,
) -> (u16, serde_json::Value) {
    let (status, _, valor) = http_ext(metodo, puerto, ruta, body, Some(TOKEN_PRUEBA), None);
    (status, valor)
}

fn esperar_salud(puerto: u16) {
    let inicio = Instant::now();
    loop {
        if TcpStream::connect(("127.0.0.1", puerto)).is_ok() {
            let (status, _) = http("GET", puerto, "/healthz", None);
            if status == 200 {
                return;
            }
        }
        if inicio.elapsed() > Duration::from_secs(15) {
            panic!("el sidecar no respondió /healthz en 15 s");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn seal_verify_ok_y_alterado() {
    let puerto = puerto_libre();
    let mut hijo = levantar(puerto);
    let _guarda = scopeguard(&mut hijo);
    esperar_salud(puerto);

    // GET /v1/status
    let (status, st) = http("GET", puerto, "/v1/status", None);
    assert_eq!(status, 200, "status: {st}");
    assert_eq!(st["notario_name"], "Test-Notario");
    assert!(!st["notario_pub"].as_str().unwrap().is_empty());

    // POST /v1/seal
    let (status, sello) = http(
        "POST",
        puerto,
        "/v1/seal",
        Some(&serde_json::json!({
            "content_base64": b64::encode(CONTENIDO),
            "label": "test-integracion",
            "attributes": { "origen": "cargo-test" },
            "proyecto_id": "tdcp",
        })),
    );
    assert_eq!(status, 200, "seal: {sello}");
    assert_eq!(sello["schema"], "csg.sello.v1");
    assert_eq!(sello["aceptado"], true, "sello rechazado: {sello}");
    assert_eq!(sello["label"], "test-integracion");
    assert_eq!(sello["attributes"]["origen"], "cargo-test");
    assert_eq!(sello["hash_contenido"], to_hex(&sha3_256(CONTENIDO)));
    assert_eq!(sello["developmentOnly"], false);
    let notario_pub = sello["notario_pub"].as_str().unwrap().to_string();
    assert!(!notario_pub.is_empty());

    // Verificación independiente con el crate (sin pasar por el sidecar).
    let sello_struct: Sello = serde_json::from_value(sello.clone()).unwrap();
    let reporte = verificar_sello(&sello_struct, &notario_pub, None).unwrap();
    assert!(
        reporte.todo_valido,
        "verificación independiente falló: {reporte:?}"
    );

    // POST /v1/verify con el contenido original -> OK
    let (status, rep) = http(
        "POST",
        puerto,
        "/v1/verify",
        Some(&serde_json::json!({
            "content_base64": b64::encode(CONTENIDO),
            "sello": sello,
        })),
    );
    assert_eq!(status, 200, "verify: {rep}");
    assert_eq!(rep["todo_valido"], true, "verify OK esperado: {rep}");
    assert_eq!(rep["checks"]["content_digest_match"], true);
    assert_eq!(rep["checks"]["cuerpo_no_alterado"], true);
    assert_eq!(rep["checks"]["firma_notario_valida"], true);
    assert_eq!(rep["checks"]["aceptado"], true);
    assert_eq!(rep["hash_contenido"], to_hex(&sha3_256(CONTENIDO)));

    // POST /v1/verify con contenido alterado -> NO válido
    let (status, rep) = http(
        "POST",
        puerto,
        "/v1/verify",
        Some(&serde_json::json!({
            "content_base64": b64::encode(b"contenido ALTERADO"),
            "sello": sello,
        })),
    );
    assert_eq!(status, 200, "verify alterado: {rep}");
    assert_eq!(
        rep["todo_valido"], false,
        "contenido alterado debe ser NO válido"
    );
    assert_eq!(rep["checks"]["content_digest_match"], false);
    // El sello en sí sigue intacto: cuerpo y firma siguen siendo válidos.
    assert_eq!(rep["checks"]["cuerpo_no_alterado"], true);
    assert_eq!(rep["checks"]["firma_notario_valida"], true);

    // POST /v1/verify con el sello manipulado (aceptado invertido) -> NO válido
    let mut sello_roto = sello.clone();
    sello_roto["aceptado"] = serde_json::json!(false);
    let (status, rep) = http(
        "POST",
        puerto,
        "/v1/verify",
        Some(&serde_json::json!({
            "content_base64": b64::encode(CONTENIDO),
            "sello": sello_roto,
        })),
    );
    assert_eq!(status, 200, "verify sello roto: {rep}");
    assert_eq!(rep["todo_valido"], false);
    assert_eq!(rep["checks"]["cuerpo_no_alterado"], false);
    assert_eq!(rep["checks"]["firma_notario_valida"], false);
    assert_eq!(rep["checks"]["aceptado"], false);

    // POST /v1/seal sin content_base64 -> 400
    let (status, err) = http("POST", puerto, "/v1/seal", Some(&serde_json::json!({})));
    assert_eq!(status, 400, "seal sin contenido: {err}");

    // POST /v1/seal con el mismo evento_id dos veces -> replay rechazado
    let cuerpo_replay = serde_json::json!({
        "content_base64": b64::encode(b"replay"),
        "proyecto_id": "tdcp",
        "evento_id": "evt-replay-test",
    });
    let (s1, sello1) = http("POST", puerto, "/v1/seal", Some(&cuerpo_replay));
    assert_eq!(s1, 200);
    assert_eq!(sello1["aceptado"], true);
    let (s2, sello2) = http("POST", puerto, "/v1/seal", Some(&cuerpo_replay));
    assert_eq!(s2, 200);
    assert_eq!(
        sello2["aceptado"], false,
        "replay debe rechazarse: {sello2}"
    );
    assert_eq!(sello2["razon"], "replay_detectado");
}

/// Mata el proceso hijo al salir del test (también si hay panic).
struct Guarda<'a>(&'a mut Child);
fn scopeguard(hijo: &mut Child) -> Guarda<'_> {
    Guarda(hijo)
}
impl Drop for Guarda<'_> {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn sin_token_401_y_healthz_abierto() {
    let puerto = puerto_libre();
    let mut hijo = levantar(puerto);
    let _guarda = scopeguard(&mut hijo);
    esperar_salud(puerto);

    // /v1/* sin token -> 401.
    let (status, _, _) = http_ext("GET", puerto, "/v1/status", None, None, None);
    assert_eq!(status, 401);
    // Con token distinto -> 401.
    let (status, _, _) = http_ext(
        "GET",
        puerto,
        "/v1/status",
        None,
        Some("token-equivocado"),
        None,
    );
    assert_eq!(status, 401);
    // /healthz queda abierto como sondeo de vida.
    let (status, _, _) = http_ext("GET", puerto, "/healthz", None, None, None);
    assert_eq!(status, 200);
    // Con el token bueno -> 200.
    let (status, _) = http("GET", puerto, "/v1/status", None);
    assert_eq!(status, 200);
}

#[test]
fn cors_sin_config_no_hay_cabecera() {
    // Sin CSG_CORS_ORIGIN no hay CORS: ninguna respuesta lleva
    // Access-Control-Allow-Origin, ni siquiera con Origin presente.
    let puerto = puerto_libre();
    let mut hijo = levantar(puerto);
    let _guarda = scopeguard(&mut hijo);
    esperar_salud(puerto);

    let (_, cabeceras, _) = http_ext(
        "GET",
        puerto,
        "/v1/status",
        None,
        Some(TOKEN_PRUEBA),
        Some("https://app.ejemplo.test"),
    );
    assert!(
        !cabeceras
            .to_ascii_lowercase()
            .contains("access-control-allow-origin"),
        "sin CORS configurado no debe haber cabecera CORS: {cabeceras}"
    );
}

#[test]
fn cors_con_config_solo_origen_permitido() {
    let puerto = puerto_libre();
    let mut hijo = levantar_con_env(puerto, &[("CSG_CORS_ORIGIN", "https://app.ejemplo.test")]);
    let _guarda = scopeguard(&mut hijo);
    esperar_salud(puerto);

    let (_, cabeceras, _) = http_ext(
        "GET",
        puerto,
        "/v1/status",
        None,
        Some(TOKEN_PRUEBA),
        Some("https://app.ejemplo.test"),
    );
    assert!(
        cabeceras.contains("Access-Control-Allow-Origin: https://app.ejemplo.test"),
        "el origen permitido debe recibir la cabecera: {cabeceras}"
    );
    let (_, cabeceras_otro, _) = http_ext(
        "GET",
        puerto,
        "/v1/status",
        None,
        Some(TOKEN_PRUEBA),
        Some("https://otro.test"),
    );
    assert!(
        !cabeceras_otro
            .to_ascii_lowercase()
            .contains("access-control-allow-origin"),
        "otro origen no debe recibir CORS: {cabeceras_otro}"
    );
}

#[test]
fn enfriamiento_se_recupera_solo_y_validacion_no_cuenta() {
    // Decisión de Arturo (2026-12-06): tras el umbral hay
    // enfriamiento temporal con auto-recuperación, y un error de
    // validación (400) nunca cuenta como fallo de conatus.
    let puerto = puerto_libre();
    let mut hijo = levantar_con_env(
        puerto,
        &[("CSG_UMBRAL_RUPTURA", "2"), ("CSG_ENFRIAMIENTO_MS", "800")],
    );
    let _guarda = scopeguard(&mut hijo);
    esperar_salud(puerto);

    let sello_valido = |evento_id: &str| {
        serde_json::json!({
            "content_base64": b64::encode(b"contenido valido"),
            "proyecto_id": "tdcp",
            "evento_id": evento_id,
        })
    };
    let sello_no_autorizado = |evento_id: &str| {
        serde_json::json!({
            "content_base64": b64::encode(b"contenido"),
            "proyecto_id": "proyecto-ajeno",
            "evento_id": evento_id,
        })
    };

    // 1) Error de validación -> 400 y no cuenta como fallo.
    let (status, _) = http("POST", puerto, "/v1/seal", Some(&serde_json::json!({})));
    assert_eq!(status, 400);
    let (_, st) = http("GET", puerto, "/v1/status", None);
    assert_eq!(st["intentos_fallidos"], 0);

    // 2) Dos fallos de autorización -> enfriamiento.
    for i in 1..=2 {
        let (status, sello) = http(
            "POST",
            puerto,
            "/v1/seal",
            Some(&sello_no_autorizado(&format!("e-noaut-{i}"))),
        );
        assert_eq!(status, 200);
        assert_eq!(sello["aceptado"], false);
        assert_eq!(sello["razon"], "firmante_no_autorizado");
    }
    let (_, st) = http("GET", puerto, "/v1/status", None);
    assert_eq!(st["intentos_fallidos"], 2);
    assert_eq!(st["estructura_rota"], true);

    // 3) En enfriamiento, sellar -> 503 con retry_after_ms.
    let (status, err) = http(
        "POST",
        puerto,
        "/v1/seal",
        Some(&sello_valido("e-valido-1")),
    );
    assert_eq!(status, 503, "en enfriamiento debe ser 503: {err}");
    assert!(err["retry_after_ms"].as_u64().unwrap_or(0) > 0);

    // 4) Ni siquiera en enfriamiento la validación cuenta: 400 y
    // los intentos siguen en 2.
    let (status, _) = http("POST", puerto, "/v1/seal", Some(&serde_json::json!({})));
    assert_eq!(status, 400);
    let (_, st) = http("GET", puerto, "/v1/status", None);
    assert_eq!(st["intentos_fallidos"], 2);

    // 5) Expirado el enfriamiento, se recupera solo: el legítimo
    // vuelve a sellar sin reiniciar nada.
    std::thread::sleep(Duration::from_millis(1100));
    let (status, sello) = http(
        "POST",
        puerto,
        "/v1/seal",
        Some(&sello_valido("e-valido-2")),
    );
    assert_eq!(status, 200, "tras el enfriamiento debe sellar: {sello}");
    assert_eq!(sello["aceptado"], true);
    let (_, st) = http("GET", puerto, "/v1/status", None);
    assert_eq!(st["estructura_rota"], false);
    assert_eq!(st["intentos_fallidos"], 0);
}
