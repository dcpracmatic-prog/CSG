//! Identidad del autor (ORCID) y del paper (arXiv) ligada al sello.
//!
//! Este módulo NO hace red: es puro y no añade dependencias. La parte
//! que sí hace red vive en `sidecar/src/identidad_http.rs` (ureq) y
//! usa los tipos y parsers de aquí. Así el crate sigue compilando y
//! probándose sin red, y la integración se prueba con fixtures.
//!
//! ACLARACIÓN (Arturo, 2026-12-06): ORCID/arXiv es SOLO un ejemplo
//! de uso abierto de CSG, no una función fijada a una plataforma ni
//! a un KMS/HSM de ninguna empresa. Es genérico, opcional e
//! intercambiable: APIs públicas sin llave, sin dependencia de un
//! vendor. Cualquier usuario puede usarlo, sustituirlo por otro
//! proveedor público (o por ninguno) o quitarlo entero sin romper
//! el sello: el sello no depende de ORCID, de arXiv, de ureq ni de
//! ninguna plataforma. Quitarlo es borrar `identidad_http.rs`,
//! `attest.rs`, la feature `attest` y las rutas `/v1/attest/*` y
//! `/v1/seal-attributed`; `/v1/seal` y `/v1/verify` quedan intactos.
//!
//! Contrato de ligadura (léelo antes de confiar en un sello con ORCID/arXiv):
//! * La atribución viaja en `Evento.metadatos` (claves `orcid_*` y
//!   `arxiv_*`). Esos metadatos forman parte del JSON canónico del
//!   evento, que el firmante firma y el notario verifica antes de
//!   sellar. Cambiarlos invalida la firma del firmante.
//! * El `Sello` en sí NO lleva los metadatos: solo lleva
//!   `hash_contenido`, `evento_id`, `firmante_pub` y la cadena. Por
//!   eso, para verificar la atribución hacen falta TRES cosas:
//!   (1) el `Sello`, (2) el `Evento` original (o sus metadatos, que
//!   el verificador re-canonicaliza y re-verifica con la firma del
//!   firmante), y (3) una re-lectura de ORCID / arXiv en ese momento.
//! * Lo que ORCID/arXiv prueban es: "en la fecha de la re-lectura,
//!   ese ORCID iD existe y tiene ese nombre, y ese arXiv id existe
//!   y tiene ese título/autores". NO prueban que el firmante sea
//!   esa persona: ORCID no autentica quién firmó. La ligadura
//!   criptográfica es firmante_pub <-> evento; la ligadura
//!   persona <-> firmante_pub es un registro fuera de banda
//!   (el autor publica su clave pública en su ORCID / en el paper).
//! * `label` / `attributes` del sidecar NO sirven para esto: son
//!   sobre (envelope) sin firmar y cualquiera puede cambiarlos sin
//!   invalidar el sello. La atribución va en `Evento.metadatos`.
//!
//! APIs públicas usadas (sin llave, solo lectura):
//! * ORCID: `GET https://pub.orcid.org/v3.0/{orcid}/person`
//!   con `Accept: application/json`. Sin token para registros públicos.
//! * arXiv: `GET https://export.arxiv.org/api/query?id_list={id}&max_results=1`
//!   (Atom XML, sin llave; la documentación pide ~3 s entre llamadas).

use std::collections::BTreeMap;
use std::fmt;

use crate::error::{Result, SelloError};
use crate::evento::Evento;

/// ORCID iD validado (ISO 7064 Mod 11-2, dígito de control).
/// Forma canónica con guiones: `0000-0002-1825-0097`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OrcidId(String);

impl OrcidId {
    /// Valida y normaliza. Acepta con o sin guiones y con espacios.
    /// Rechaza iDs con dígito de control incorrecto.
    pub fn nuevo(input: &str) -> Result<Self> {
        let limpio: String = input
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect::<String>()
            .to_ascii_uppercase();
        if limpio.len() != 16 || !limpio[..15].chars().all(|c| c.is_ascii_digit()) {
            return Err(SelloError::Validacion(format!(
                "ORCID iD inválido (se esperaban 16 dígitos): {input}"
            )));
        }
        let ultimo = limpio.chars().nth(15).unwrap();
        if !(ultimo.is_ascii_digit() || ultimo == 'X') {
            return Err(SelloError::Validacion(format!(
                "ORCID iD inválido (último carácter): {input}"
            )));
        }
        let esperado = digito_control_orcid(&limpio[..15]);
        if esperado != ultimo {
            return Err(SelloError::Validacion(format!(
                "ORCID iD inválido (dígito de control: esperado {esperado}, recibido {ultimo}): {input}"
            )));
        }
        Ok(Self(format!(
            "{}-{}-{}-{}",
            &limpio[0..4],
            &limpio[4..8],
            &limpio[8..12],
            &limpio[12..16]
        )))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Sin guiones, como lo espera la URL de la API.
    pub fn sin_guiones(&self) -> String {
        self.0.replace('-', "")
    }
}

impl std::fmt::Display for OrcidId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Dígito de control ISO 7064 Mod 11-2 para los primeros 15 dígitos.
pub fn digito_control_orcid(primeros_15: &str) -> char {
    let mut total: u32 = 0;
    for c in primeros_15.chars() {
        total = (total + c.to_digit(10).unwrap_or(0)) * 2;
    }
    let resto = total % 11;
    let control = (12 - resto) % 11;
    if control == 10 {
        'X'
    } else {
        char::from_digit(control, 10).unwrap_or('0')
    }
}

/// Identificador de arXiv validado.
/// Acepta `9912.99999`, `9912.99999v2`, `hep-th/9912999` y el prefijo
/// (ids ficticios, solo ejemplos de formato)
/// `arXiv:`. La versión, si se da, queda guardada aparte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArxivId {
    pub id: String,
    pub version: Option<u32>,
}

impl ArxivId {
    pub fn nuevo(input: &str) -> Result<Self> {
        let mut s = input.trim().to_string();
        if let Some(resto) = s
            .strip_prefix("arXiv:")
            .or_else(|| s.strip_prefix("arxiv:"))
        {
            s = resto.to_string();
        }
        // Separar versión `vN` al final.
        let (base, version) = match s.rfind('v') {
            Some(pos) if pos > 0 && s[pos + 1..].chars().all(|c| c.is_ascii_digit()) => {
                let v: u32 = s[pos + 1..]
                    .parse()
                    .map_err(|_| SelloError::Validacion(format!("arXiv id inválido: {input}")))?;
                (s[..pos].to_string(), Some(v))
            }
            _ => (s.clone(), None),
        };
        if !es_arxiv_valido(&base) {
            return Err(SelloError::Validacion(format!(
                "arXiv id inválido (se esperaba YYMM.NNNNN o archivo/YYMMNNN): {input}"
            )));
        }
        Ok(Self { id: base, version })
    }

    /// Id con versión si la hay, como lo espera `id_list` de la API.
    pub fn para_api(&self) -> String {
        match self.version {
            Some(v) => format!("{}v{v}", self.id),
            None => self.id.clone(),
        }
    }
}

impl std::fmt::Display for ArxivId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.para_api())
    }
}

fn es_arxiv_valido(base: &str) -> bool {
    // Nuevo estilo: YYMM.NNNNN (4 o 5 dígitos desde 2015).
    if let Some((yymm, num)) = base.split_once('.') {
        return yymm.len() == 4
            && yymm.chars().all(|c| c.is_ascii_digit())
            && (num.len() == 4 || num.len() == 5)
            && num.chars().all(|c| c.is_ascii_digit());
    }
    // Viejo estilo: archivo/YYMMNNN (p. ej. hep-th/9912999).
    if let Some((archivo, num)) = base.split_once('/') {
        return !archivo.is_empty()
            && archivo
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
            && num.len() == 7
            && num.chars().all(|c| c.is_ascii_digit());
    }
    false
}

/// Metadatos de un paper de arXiv (lo que devuelve la API Atom).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaperMetadata {
    pub arxiv_id: ArxivId,
    pub titulo: String,
    pub autores: Vec<String>,
    pub resumen: String,
    pub publicado: String,
    pub actualizado: String,
    pub doi: Option<String>,
    pub categorias: Vec<String>,
}

/// Atribución completa que se liga a un evento.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Atribucion {
    pub nombre_autor: String,
    pub orcid: Option<OrcidId>,
    pub paper: Option<PaperMetadata>,
}

impl Atribucion {
    /// Metadatos que van dentro de `Evento.metadatos` (firmados).
    /// Claves estables; no cambiarlas sin versionar el contrato.
    pub fn a_metadatos(&self) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        m.insert("autor_nombre".to_string(), self.nombre_autor.clone());
        if let Some(orcid) = &self.orcid {
            m.insert("orcid_id".to_string(), orcid.to_string());
        }
        if let Some(paper) = &self.paper {
            m.insert("arxiv_id".to_string(), paper.arxiv_id.para_api());
            m.insert("arxiv_titulo".to_string(), paper.titulo.clone());
            m.insert("arxiv_autores".to_string(), paper.autores.join("; "));
            m.insert("arxiv_publicado".to_string(), paper.publicado.clone());
            if let Some(doi) = &paper.doi {
                m.insert("arxiv_doi".to_string(), doi.clone());
            }
        }
        m
    }

    /// Añade la atribución a un evento (devuelve el evento modificado).
    pub fn aplicar_a_evento(&self, mut evento: Evento) -> Evento {
        for (k, v) in self.a_metadatos() {
            evento.metadatos.insert(k, v);
        }
        evento
    }

    /// Verifica que los metadatos de un evento coinciden con esta
    /// atribución esperada (comparación exacta de las claves presentes).
    pub fn coincide_con_evento(&self, evento: &Evento) -> bool {
        let esperados = self.a_metadatos();
        esperados
            .iter()
            .all(|(k, v)| evento.metadatos.get(k).map(|x| x == v).unwrap_or(false))
    }
}

/// Extrae el nombre del JSON de `/person` de ORCID:
/// `name.given-names.value` + `name.family-name.value`.
/// Devuelve `None` si el registro no trae nombre público.
pub fn orcid_nombre_desde_person_json(v: &serde_json::Value) -> Option<String> {
    let nombre = v.get("name")?;
    let dado = nombre
        .get("given-names")
        .and_then(|x| x.get("value"))
        .and_then(|x| x.as_str())
        .unwrap_or("");
    let familia = nombre
        .get("family-name")
        .and_then(|x| x.get("value"))
        .and_then(|x| x.as_str())
        .unwrap_or("");
    let completo = format!("{dado} {familia}").trim().to_string();
    if completo.is_empty() {
        None
    } else {
        Some(completo)
    }
}

/// Extrae un campo `<tag>...</tag>` de un fragmento XML (sin parser
/// externo: la API de arXiv devuelve Atom simple). Devuelve el texto
/// limpio (espacios/newlines colapsados, entidades básicas resueltas).
fn extraer_tag(xml: &str, tag: &str) -> Option<String> {
    let inicio = format!("<{tag}>");
    let fin = format!("</{tag}>");
    let a = xml.find(&inicio)? + inicio.len();
    let b = xml[a..].find(&fin)? + a;
    Some(limpiar_texto_xml(&xml[a..b]))
}

fn limpiar_texto_xml(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Parsea la primera `<entry>` de una respuesta Atom de arXiv.
/// No es un parser XML general: solo lee los campos que el contrato
/// necesita y falla (en vez de inventar) si falta `<entry>`, `<id>`
/// o `<title>`.
pub fn arxiv_desde_atom(xml: &str) -> Result<PaperMetadata> {
    let entrada = xml
        .find("<entry>")
        .and_then(|a| {
            xml[a..]
                .find("</entry>")
                .map(|b| xml[a + "<entry>".len()..a + b].to_string())
        })
        .ok_or_else(|| SelloError::Validacion("arXiv Atom sin <entry>".to_string()))?;
    let id_url = extraer_tag(&entrada, "id")
        .ok_or_else(|| SelloError::Validacion("arXiv Atom sin <id>".to_string()))?;
    // <id> es una URL: https://arxiv.org/abs/9912.99999v2
    let id_crudo = id_url.rsplit('/').next().unwrap_or("").to_string();
    let arxiv_id = ArxivId::nuevo(&id_crudo)?;
    let titulo = extraer_tag(&entrada, "title")
        .ok_or_else(|| SelloError::Validacion("arXiv Atom sin <title>".to_string()))?;
    let mut autores = Vec::new();
    let mut resto = entrada.as_str();
    while let Some(pos) = resto.find("<author>") {
        let frag = &resto[pos..];
        if let Some(fin) = frag.find("</author>") {
            if let Some(n) = extraer_tag(&frag[..fin], "name") {
                autores.push(n);
            }
            resto = &frag[fin + "</author>".len()..];
        } else {
            break;
        }
    }
    let mut categorias = Vec::new();
    // <category term="cs.LG" .../> — atributo, no contenido.
    let mut r = entrada.as_str();
    while let Some(pos) = r.find("<category") {
        let frag = &r[pos..];
        if let Some(t) = frag.find("term=\"") {
            let inicio = t + "term=\"".len();
            if let Some(fin) = frag[inicio..].find('"') {
                categorias.push(frag[inicio..inicio + fin].to_string());
            }
        }
        let avance = frag.find("/>").map(|x| x + 2).unwrap_or(1);
        r = &frag[avance..];
        if r.is_empty() {
            break;
        }
    }
    Ok(PaperMetadata {
        arxiv_id,
        titulo,
        autores,
        resumen: extraer_tag(&entrada, "summary").unwrap_or_default(),
        publicado: extraer_tag(&entrada, "published").unwrap_or_default(),
        actualizado: extraer_tag(&entrada, "updated").unwrap_or_default(),
        doi: extraer_tag(&entrada, "arxiv:doi"),
        categorias,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orcid_carberry_valido() {
        // Josiah Carberry, el investigador ficticio de la propia
        // documentación de ORCID.
        let id = OrcidId::nuevo("0000-0002-1825-0097").unwrap();
        assert_eq!(id.as_str(), "0000-0002-1825-0097");
        assert_eq!(id.sin_guiones(), "0000000218250097");
    }

    #[test]
    fn orcid_sin_guiones_y_con_espacios() {
        let id = OrcidId::nuevo(" 0000000218250097 ").unwrap();
        assert_eq!(id.as_str(), "0000-0002-1825-0097");
    }

    #[test]
    fn orcid_digito_control_incorrecto_se_rechaza() {
        assert!(OrcidId::nuevo("0000-0002-1825-0098").is_err());
        assert!(OrcidId::nuevo("0000-0002-1825-009").is_err());
    }

    #[test]
    fn arxiv_ids_validos() {
        assert_eq!(
            ArxivId::nuevo("9912.99999").unwrap().para_api(),
            "9912.99999"
        );
        assert_eq!(
            ArxivId::nuevo("arXiv:9912.99999v2").unwrap().para_api(),
            "9912.99999v2"
        );
        assert_eq!(
            ArxivId::nuevo("hep-th/9912999").unwrap().para_api(),
            "hep-th/9912999"
        );
        assert!(ArxivId::nuevo("no-es-un-id").is_err());
        assert!(ArxivId::nuevo("2301.07").is_err());
    }

    #[test]
    fn arxiv_atom_minimo_se_parsea() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xmlns:arxiv="http://arxiv.org/schemas/atom">
<entry>
<id>http://arxiv.org/abs/9912.99999v1</id>
<updated>2023-01-15T00:00:00Z</updated>
<published>2023-01-15T00:00:00Z</published>
<title>Un titulo  de  prueba</title>
<summary>Resumen.</summary>
<author><name>Ana Ejemplo</name></author>
<author><name>Luis Prueba</name></author>
<arxiv:doi>10.48550/arXiv.9912.99999</arxiv:doi>
<category term="cs.LG" scheme="http://arxiv.org/schemas/atom"/>
</entry>
</feed>"#;
        let paper = arxiv_desde_atom(xml).unwrap();
        assert_eq!(paper.arxiv_id.para_api(), "9912.99999v1");
        assert_eq!(paper.titulo, "Un titulo de prueba");
        assert_eq!(paper.autores, vec!["Ana Ejemplo", "Luis Prueba"]);
        assert_eq!(paper.doi.as_deref(), Some("10.48550/arXiv.9912.99999"));
        assert_eq!(paper.categorias, vec!["cs.LG"]);
    }

    #[test]
    fn arxiv_atom_sin_entry_falla() {
        assert!(arxiv_desde_atom("<feed></feed>").is_err());
    }

    #[test]
    fn orcid_person_ejemplo_ficticio_se_parsea() {
        // Fixture SINTÉTICO local
        // (tests/fixtures/orcid-0000-0002-1825-0097-person.json):
        // Josiah Carberry es la persona ficticia de prueba oficial
        // de ORCID, no una persona real. No se descarga ni se guarda
        // ningún registro real: lo que se prueba es el parseo.
        let texto = include_str!("../tests/fixtures/orcid-0000-0002-1825-0097-person.json");
        let v: serde_json::Value = serde_json::from_str(texto).unwrap();
        assert_eq!(
            orcid_nombre_desde_person_json(&v).as_deref(),
            Some("Josiah Carberry")
        );
    }

    #[test]
    fn arxiv_atom_ejemplo_ficticio_se_parsea() {
        // Fixture SINTÉTICO local
        // (tests/fixtures/arxiv-9912.99999-atom.xml): título y
        // autores inventados, id ficticio que no existe en arXiv.
        // Lo que se prueba es el parseo, no un paper real.
        let xml = include_str!("../tests/fixtures/arxiv-9912.99999-atom.xml");
        let paper = arxiv_desde_atom(xml).unwrap();
        assert_eq!(paper.arxiv_id.para_api(), "9912.99999v1");
        assert_eq!(
            paper.titulo,
            "Un paper ficticio de ejemplo para probar el sello"
        );
        assert_eq!(paper.autores, vec!["Ana Ejemplo", "Luis Prueba"]);
        assert_eq!(paper.publicado, "1999-12-31T00:00:00Z");
        // Este fixture ficticio no trae DOI: doi es None, no
        // inventado. (El test mínimo sí trae doi y lo verifica.)
        assert_eq!(paper.doi, None);
    }

    #[test]
    fn orcid_nombre_desde_person() {
        let v: serde_json::Value = serde_json::json!({
            "name": {
                "given-names": {"value": "Josiah"},
                "family-name": {"value": "Carberry"}
            }
        });
        assert_eq!(
            orcid_nombre_desde_person_json(&v).as_deref(),
            Some("Josiah Carberry")
        );
        assert!(orcid_nombre_desde_person_json(&serde_json::json!({})).is_none());
    }

    #[test]
    fn atribucion_va_a_metadatos_firmados() {
        let atr = Atribucion {
            nombre_autor: "Josiah Carberry".to_string(),
            orcid: Some(OrcidId::nuevo("0000-0002-1825-0097").unwrap()),
            paper: None,
        };
        let m = atr.a_metadatos();
        assert_eq!(
            m.get("orcid_id").map(String::as_str),
            Some("0000-0002-1825-0097")
        );
        assert_eq!(
            m.get("autor_nombre").map(String::as_str),
            Some("Josiah Carberry")
        );
        // Las claves van al evento, no al sobre del sidecar.
        assert!(!m.contains_key("label"));
    }
}
