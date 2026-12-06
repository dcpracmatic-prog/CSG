//! Cliente HTTP (solo lectura, sin llave) para ORCID y arXiv.
//!
//! Cliente propio con std + rustls (sin ureq): ureq 2.12 no
//! funcionaba en este sandbox — el túnel CONNECT + TLS se cerraba
//! al leer la respuesta — mientras que el mismo CONNECT y el mismo
//! handshake rustls hechos a mano funcionan (verificado en vivo
//! contra pub.orcid.org: HTTP 200). El cliente hace:
//! * TCP al host, o CONNECT al proxy de salida si el entorno
//!   define `HTTPS_PROXY`/`HTTP_PROXY` (con `Proxy-Authorization`
//!   Basic si la URL trae credenciales), respetando `NO_PROXY`.
//! * Handshake TLS con rustls; raíces = CAs del sistema
//!   (`rustls-native-certs`, que lee `SSL_CERT_FILE` y el almacén
//!   del sistema) + raíces webpki de respaldo. Sin proxy en el
//!   entorno, conecta directo. Nunca se desactiva la verificación.
//! * GET HTTP/1.1 con `Connection: close`; lee el cuerpo por
//!   `Content-Length`, por `chunked` o hasta el cierre.
//!
//! Reglas:
//! * Solo `GET` a dos hosts fijos: `pub.orcid.org` y
//!   `export.arxiv.org`. Nada de URLs arbitrarias del cliente.
//! * ORCID: `Accept: application/json`, 10 s de timeout.
//! * arXiv: la documentación pide ~3 s entre llamadas; este cliente
//!   guarda el instante de la última llamada y espera lo que falte.
//! * Nunca se envía un secreto: estas APIs son públicas y no llevan
//!   token. Si ORCID/arXiv devuelven 404, el error dice "no existe
//!   ese iD", no se inventa un nombre/título.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use sello_integridad::identidad::{
    arxiv_desde_atom, orcid_nombre_desde_person_json, ArxivId, OrcidId, PaperMetadata,
};

pub struct ClientePublico {
    timeout: Duration,
    ultima_arxiv: std::sync::Mutex<Option<Instant>>,
}

/// Configuración de un proxy HTTP de salida (del entorno).
struct ProxyCfg {
    host: String,
    puerto: u16,
    usuario: Option<String>,
    clave: Option<String>,
}

impl ProxyCfg {
    /// Parsea `http://[usuario:clave@]host[:puerto]`.
    fn parse(url: &str) -> Option<Self> {
        let sin_esquema = url.strip_prefix("http://").unwrap_or(url);
        let sin_esquema = sin_esquema.trim_end_matches('/');
        if sin_esquema.is_empty() {
            return None;
        }
        let (credenciales, host_puerto) = match sin_esquema.rsplit_once('@') {
            Some((c, h)) => (Some(c), h),
            None => (None, sin_esquema),
        };
        let (usuario, clave) = match credenciales {
            Some(c) => match c.split_once(':') {
                Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
                None => (Some(c.to_string()), None),
            },
            None => (None, None),
        };
        let (host, puerto) = match host_puerto.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() => (h.to_string(), p.parse().unwrap_or(80)),
            _ => (host_puerto.to_string(), 80),
        };
        if host.is_empty() {
            return None;
        }
        Some(Self {
            host,
            puerto,
            usuario,
            clave,
        })
    }

    /// Valor de `Proxy-Authorization: Basic ...`, si hay credenciales.
    fn autorizacion(&self) -> Option<String> {
        match (&self.usuario, &self.clave) {
            (Some(u), Some(p)) => Some(b64_encode(format!("{u}:{p}").as_bytes())),
            _ => None,
        }
    }
}

fn b64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for g in data.chunks(3) {
        let n = ((g[0] as u32) << 16)
            | ((g.get(1).copied().unwrap_or(0) as u32) << 8)
            | (g.get(2).copied().unwrap_or(0) as u32);
        out.push(T[(n >> 18 & 63) as usize] as char);
        out.push(T[(n >> 12 & 63) as usize] as char);
        out.push(if g.len() > 1 {
            T[(n >> 6 & 63) as usize] as char
        } else {
            '='
        });
        out.push(if g.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// ¿Está `host` en NO_PROXY/no_proxy? (lista por comas; `*` = todo).
fn en_no_proxy(host: &str) -> bool {
    let lista = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .unwrap_or_default();
    for item in lista.split(',') {
        let item = item.trim().trim_start_matches('.');
        if item.is_empty() {
            continue;
        }
        if item == "*" || host == item || host.ends_with(&format!(".{item}")) {
            return true;
        }
    }
    false
}

/// Proxy de salida del entorno para `host`, si lo hay.
fn proxy_del_entorno(host: &str) -> Option<ProxyCfg> {
    if en_no_proxy(host) {
        return None;
    }
    for var in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if let Ok(v) = std::env::var(var) {
            if let Some(p) = ProxyCfg::parse(&v) {
                return Some(p);
            }
        }
    }
    None
}

impl ClientePublico {
    pub fn nuevo() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            ultima_arxiv: std::sync::Mutex::new(None),
        }
    }

    /// Configuración TLS: raíces webpki + CAs del sistema (que
    /// incluyen la CA del proxy de salida si el entorno la usa, vía
    /// `SSL_CERT_FILE` o el almacén del sistema). Sin verificación
    /// desactivada: un certificado que nadie confía se rechaza.
    fn config_tls() -> Result<Arc<ClientConfig>, String> {
        let mut raices = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        match rustls_native_certs::load_native_certs() {
            Ok(certs) => {
                let (validas, invalidas) = raices.add_parsable_certificates(certs);
                if validas == 0 {
                    eprintln!(
                        "[CSG] aviso: el sistema no aportó CAs válidas ({invalidas} inválidas); se usan solo las raíces webpki"
                    );
                }
            }
            Err(e) => eprintln!(
                "[CSG] aviso: no se pudieron cargar las CAs del sistema ({e}); se usan solo las raíces webpki"
            ),
        }
        Ok(Arc::new(
            ClientConfig::builder()
                .with_root_certificates(raices)
                .with_no_client_auth(),
        ))
    }

    /// TCP a `host:puerto`, por CONNECT al proxy si el entorno lo pide.
    /// La respuesta del CONNECT se lee byte a byte hasta el doble
    /// CRLF, sin búfer que pueda tragarse bytes del TLS posterior.
    fn conectar(&self, host: &str, puerto: u16) -> Result<TcpStream, String> {
        match proxy_del_entorno(host) {
            Some(proxy) => {
                let mut stream =
                    TcpStream::connect((proxy.host.as_str(), proxy.puerto)).map_err(|e| {
                        format!("conectar al proxy {}:{}: {e}", proxy.host, proxy.puerto)
                    })?;
                stream
                    .set_read_timeout(Some(self.timeout))
                    .map_err(|e| e.to_string())?;
                stream
                    .set_write_timeout(Some(self.timeout))
                    .map_err(|e| e.to_string())?;
                let mut req = format!(
                    "CONNECT {host}:{puerto} HTTP/1.1\r\nHost: {host}:{puerto}\r\nProxy-Connection: Keep-Alive\r\n"
                );
                if let Some(auth) = proxy.autorizacion() {
                    req.push_str(&format!("Proxy-Authorization: Basic {auth}\r\n"));
                }
                req.push_str("\r\n");
                stream
                    .write_all(req.as_bytes())
                    .map_err(|e| format!("enviar CONNECT: {e}"))?;
                stream.flush().map_err(|e| format!("enviar CONNECT: {e}"))?;
                let respuesta = leer_hasta_doble_crlf(&mut stream)
                    .map_err(|e| format!("leer respuesta CONNECT: {e}"))?;
                let primera = respuesta.lines().next().unwrap_or("");
                if !primera.contains(" 200") {
                    return Err(format!(
                        "proxy CONNECT {host}:{puerto} rechazado: {}",
                        primera.trim()
                    ));
                }
                Ok(stream)
            }
            None => {
                let stream = TcpStream::connect((host, puerto))
                    .map_err(|e| format!("conectar a {host}:{puerto}: {e}"))?;
                stream
                    .set_read_timeout(Some(self.timeout))
                    .map_err(|e| e.to_string())?;
                stream
                    .set_write_timeout(Some(self.timeout))
                    .map_err(|e| e.to_string())?;
                Ok(stream)
            }
        }
    }

    /// GET https a un host fijo. Devuelve (status, cuerpo).
    fn get_https(
        &self,
        host: &str,
        ruta: &str,
        accept: Option<&str>,
    ) -> Result<(u16, Vec<u8>), String> {
        let config = Self::config_tls()?;
        let stream = self.conectar(host, 443)?;
        // ServerName propio ('static): el &str no vive lo bastante
        // para ClientConnection::new.
        let nombre: ServerName<'static> = ServerName::try_from(host.to_owned())
            .map_err(|e| format!("nombre de servidor inválido {host}: {e}"))?;
        let conn =
            ClientConnection::new(config, nombre).map_err(|e| format!("TLS con {host}: {e}"))?;
        let mut tls = StreamOwned::new(conn, stream);
        let mut peticion = format!("GET {ruta} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
        if let Some(a) = accept {
            peticion.push_str(&format!("Accept: {a}\r\n"));
        }
        peticion.push_str("\r\n");
        tls.write_all(peticion.as_bytes())
            .map_err(|e| format!("{host}: enviar petición: {e}"))?;
        tls.flush()
            .map_err(|e| format!("{host}: enviar petición: {e}"))?;

        let mut lector = BufReader::new(tls);
        let mut linea_status = String::new();
        lector
            .read_line(&mut linea_status)
            .map_err(|e| format!("{host}: leer respuesta: {e}"))?;
        let status: u16 = linea_status
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("{host}: línea de estado inválida: {}", linea_status.trim()))?;

        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        loop {
            let mut linea = String::new();
            lector
                .read_line(&mut linea)
                .map_err(|e| format!("{host}: leer cabeceras: {e}"))?;
            let linea = linea.trim_end();
            if linea.is_empty() {
                break;
            }
            if let Some((k, v)) = linea.split_once(':') {
                match k.trim().to_ascii_lowercase().as_str() {
                    "content-length" => content_length = v.trim().parse().ok(),
                    "transfer-encoding" if v.to_ascii_lowercase().contains("chunked") => {
                        chunked = true
                    }
                    _ => {}
                }
            }
        }

        let mut cuerpo = Vec::new();
        if chunked {
            loop {
                let mut linea = String::new();
                lector
                    .read_line(&mut linea)
                    .map_err(|e| format!("{host}: leer chunk: {e}"))?;
                let tam = linea.trim().split(';').next().unwrap_or("").trim();
                let n = usize::from_str_radix(tam, 16)
                    .map_err(|_| format!("{host}: tamaño de chunk inválido: {tam}"))?;
                if n == 0 {
                    // Línea final tras el chunk 0.
                    let mut resto = String::new();
                    let _ = lector.read_line(&mut resto);
                    break;
                }
                let mut buf = vec![0u8; n];
                lector
                    .read_exact(&mut buf)
                    .map_err(|e| format!("{host}: leer chunk: {e}"))?;
                cuerpo.extend_from_slice(&buf);
                let mut crlf = [0u8; 2];
                lector
                    .read_exact(&mut crlf)
                    .map_err(|e| format!("{host}: leer chunk: {e}"))?;
            }
        } else if let Some(n) = content_length {
            let mut buf = vec![0u8; n];
            lector
                .read_exact(&mut buf)
                .map_err(|e| format!("{host}: leer cuerpo: {e}"))?;
            cuerpo = buf;
        } else {
            lector
                .read_to_end(&mut cuerpo)
                .map_err(|e| format!("{host}: leer cuerpo: {e}"))?;
        }
        Ok((status, cuerpo))
    }

    /// Nombre público de un ORCID iD, o `None` si el registro no trae
    /// nombre público. Error si el iD no existe (404) o la red falla.
    pub fn orcid_nombre(&self, orcid: &OrcidId) -> Result<Option<String>, String> {
        // Con guiones: la API de ORCID devuelve 404 con el id sin
        // guiones (verificado con curl: 200 con guiones, 404 sin).
        let ruta = format!("/v3.0/{}/person", orcid);
        let (status, cuerpo) = self
            .get_https("pub.orcid.org", &ruta, Some("application/json"))
            .map_err(|e| format!("ORCID {orcid}: {e}"))?;
        if status == 404 {
            return Err(format!("ORCID iD no encontrado: {orcid}"));
        }
        if status != 200 {
            return Err(format!("ORCID {orcid}: HTTP {status}"));
        }
        let valor: serde_json::Value = serde_json::from_slice(&cuerpo)
            .map_err(|e| format!("ORCID {orcid}: respuesta no JSON: {e}"))?;
        Ok(orcid_nombre_desde_person_json(&valor))
    }

    /// Metadatos de un paper por su arXiv id (con o sin versión).
    pub fn arxiv_paper(&self, arxiv: &ArxivId) -> Result<PaperMetadata, String> {
        self.esperar_turno_arxiv();
        let ruta = format!("/api/query?id_list={}&max_results=1", arxiv.para_api());
        let (status, cuerpo) = self
            .get_https("export.arxiv.org", &ruta, None)
            .map_err(|e| format!("arXiv {}: {e}", arxiv.para_api()))?;
        if status != 200 {
            return Err(format!("arXiv {}: HTTP {status}", arxiv.para_api()));
        }
        let xml = String::from_utf8(cuerpo)
            .map_err(|e| format!("arXiv {}: respuesta no UTF-8: {e}", arxiv.para_api()))?;
        arxiv_desde_atom(&xml).map_err(|e| format!("arXiv {}: {e}", arxiv.para_api()))
    }

    fn esperar_turno_arxiv(&self) {
        let mut guard = self.ultima_arxiv.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ultima) = *guard {
            let pasado = ultima.elapsed();
            if pasado < Duration::from_secs(3) {
                std::thread::sleep(Duration::from_secs(3) - pasado);
            }
        }
        *guard = Some(Instant::now());
    }
}

/// Lee bytes hasta el doble CRLF (`\r\n\r\n`), byte a byte, sin
/// búfer: así no se traga nada de lo que venga después (el TLS).
fn leer_hasta_doble_crlf(stream: &mut TcpStream) -> std::io::Result<String> {
    let mut out = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte)?;
        out.push(byte[0]);
        if out.ends_with(b"\r\n\r\n") {
            break;
        }
        if out.len() > 64 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "respuesta CONNECT demasiado grande",
            ));
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

impl Default for ClientePublico {
    fn default() -> Self {
        Self::nuevo()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_se_parsea_con_credenciales() {
        let p = ProxyCfg::parse("http://usuario:clave@proxy.test:3128").unwrap();
        assert_eq!(p.host, "proxy.test");
        assert_eq!(p.puerto, 3128);
        assert_eq!(p.usuario.as_deref(), Some("usuario"));
        assert_eq!(p.autorizacion().as_deref(), Some("dXN1YXJpbzpjbGF2ZQ=="));
    }

    #[test]
    fn proxy_sin_esquema_ni_puerto() {
        let p = ProxyCfg::parse("proxy.test").unwrap();
        assert_eq!(p.host, "proxy.test");
        assert_eq!(p.puerto, 80);
        assert!(p.autorizacion().is_none());
        assert!(ProxyCfg::parse("").is_none());
        assert!(ProxyCfg::parse("http://").is_none());
    }
}
