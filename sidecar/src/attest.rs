//! Endpoints de atribución ORCID / arXiv (nuevos, opcionales).
//!
//! * `POST /v1/attest/orcid` — `{"orcid_id": "..."}`
//!   -> `{"orcid_id", "nombre"}` (nombre público o null).
//! * `POST /v1/attest/arxiv` — `{"arxiv_id": "..."}`
//!   -> `{"arxiv_id", "titulo", "autores", "publicado", "doi"}`.
//! * `POST /v1/seal-attributed` — como `/v1/seal`, más
//!   `"orcid_id"` y/o `"arxiv_id"` opcionales. La atribución se
//!   verifica contra ORCID/arXiv ANTES de firmar y va en
//!   `Evento.metadatos` (firmado por el firmante), nunca en el sobre
//!   `label`/`attributes` (sin firmar).
//!
//! Si ORCID/arXiv no responden o el id no existe: 502, sin sellar.

use sello_integridad::identidad::{ArxivId, Atribucion, OrcidId};
use serde_json::{json, Value};

use crate::identidad_http::ClientePublico;
use crate::Estado;

fn parse_json_body(body: Option<&[u8]>) -> Result<Value, (u16, Value)> {
    let raw = body.unwrap_or(b"{}");
    serde_json::from_slice(raw).map_err(|_| (400, json!({ "error": "invalid JSON" })))
}

fn campo_str(body: &Value, campo: &str) -> Option<String> {
    body.get(campo)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn attest_orcid(_estado: &Estado, body: Option<&[u8]>) -> (u16, Value) {
    let body = match parse_json_body(body) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let Some(id_txt) = campo_str(&body, "orcid_id") else {
        return (400, json!({ "error": "orcid_id required" }));
    };
    let orcid = match OrcidId::nuevo(&id_txt) {
        Ok(id) => id,
        Err(e) => return (400, json!({ "error": format!("{e}") })),
    };
    let cliente = ClientePublico::nuevo();
    match cliente.orcid_nombre(&orcid) {
        Ok(nombre) => (
            200,
            json!({ "orcid_id": orcid.to_string(), "nombre": nombre }),
        ),
        Err(e) => (502, json!({ "error": e })),
    }
}

pub fn attest_arxiv(_estado: &Estado, body: Option<&[u8]>) -> (u16, Value) {
    let body = match parse_json_body(body) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let Some(id_txt) = campo_str(&body, "arxiv_id") else {
        return (400, json!({ "error": "arxiv_id required" }));
    };
    let arxiv = match ArxivId::nuevo(&id_txt) {
        Ok(id) => id,
        Err(e) => return (400, json!({ "error": format!("{e}") })),
    };
    let cliente = ClientePublico::nuevo();
    match cliente.arxiv_paper(&arxiv) {
        Ok(paper) => (
            200,
            json!({
                "arxiv_id": paper.arxiv_id.para_api(),
                "titulo": paper.titulo,
                "autores": paper.autores,
                "publicado": paper.publicado,
                "doi": paper.doi,
            }),
        ),
        Err(e) => (502, json!({ "error": e })),
    }
}

/// Sella con atribución verificada. Reutiliza `crate::sellar` para el
/// sellado en sí; aquí solo se construye el evento atribuido.
/// Para no duplicar la lógica de `sellar`, esta función vive en
/// `main.rs` como `sellar_atribuido` en el parche final; este archivo
/// expone solo la parte de verificación de la atribución.
pub fn verificar_atribucion(body: &Value) -> Result<Atribucion, (u16, Value)> {
    let cliente = ClientePublico::nuevo();
    let mut nombre = campo_str(body, "autor_nombre").unwrap_or_default();
    let mut orcid = None;
    if let Some(id_txt) = campo_str(body, "orcid_id") {
        let id = OrcidId::nuevo(&id_txt).map_err(|e| (400, json!({ "error": format!("{e}") })))?;
        // Verificar que existe y tomar el nombre público si no se dio.
        let nombre_publico = cliente
            .orcid_nombre(&id)
            .map_err(|e| (502, json!({ "error": e })))?;
        if nombre.is_empty() {
            nombre = nombre_publico.unwrap_or_default();
        }
        orcid = Some(id);
    }
    let mut paper = None;
    if let Some(id_txt) = campo_str(body, "arxiv_id") {
        let id = ArxivId::nuevo(&id_txt).map_err(|e| (400, json!({ "error": format!("{e}") })))?;
        paper = Some(
            cliente
                .arxiv_paper(&id)
                .map_err(|e| (502, json!({ "error": e })))?,
        );
    }
    if nombre.is_empty() {
        nombre = "sin-nombre".to_string();
    }
    Ok(Atribucion {
        nombre_autor: nombre,
        orcid,
        paper,
    })
}
