[![Rust CI](https://github.com/dcpracmatic-prog/CSG/actions/workflows/ci.yml/badge.svg)](https://github.com/dcpracmatic-prog/CSG/actions/workflows/ci.yml)
# CSG — Sello de Integridad (Rust)

Sello criptográfico de integridad para activos de ingeniería: firmas
Ed25519, SHA3-256, cadena de sellos verificable, anti-replay, conatus
con enfriamiento temporal y damage_log cifrado (AES-256-GCM +
Argon2id). Dos crates Rust:

- **`sello-integridad-rust/`** — la librería (`sello_integridad`):
  el núcleo funcional, autocontenido, usable directo desde Rust sin
  HTTP ni tokens. Notario + Firmante + cadena de sellos +
  `NotarioProtegido` (conatus + enfriamiento) +
  `NotarioPersistente` / `AlmacenSellos` (persistencia en texto o
  cifrada).
- **`sidecar/`** — el adaptador HTTP opcional (`csg-sidecar`): una
  envoltura fina sobre el crate (std + rustls solo para el ejemplo
  ORCID/arXiv). Añade el transporte: token `CSG_API_TOKEN`, CORS
  explícito `CSG_CORS_ORIGIN` y persistencia cifrada `CSG_DATA_DIR`.
  Nada de esto vive en la librería: quien usa CSG como función no
  necesita HTTP ni tokens; la seguridad depende del proceso llamador.

Verificado en sandbox 2026-12-06 (ver `VERIFICACION.md` en este
mismo árbol): `cargo fmt --check`, `cargo clippy --all-targets
--all-features -- -D warnings` y `cargo test --all-targets` limpios
en los dos crates, ejemplos y sidecar en vivo con curl.

## Requisitos

- Rust estable / Cargo (probado con 1.99.1).

## Uso rápido — librería

```bash
cd sello-integridad-rust
cargo test --lib
cargo run --example demo_protegido
cargo run --example demo_api
```

```rust
use sello_integridad::{
    Firmante, NotarioProtegido, PoliticaConatus, ClaveMaestraDanio, verificar_sello,
};

let politica = PoliticaConatus {
    umbral_ruptura: 5,
    factor_endurecimiento: 1.6,
    retardo_base_ms: 50,
    enfriamiento_ms: 30_000,
};
let master = ClaveMaestraDanio::generar(); // o desde secreto externo
let notario = NotarioProtegido::con_politica("Mi Empresa", politica, Some(master));
let ingeniero = Firmante::generar("Arturo");
notario.registrar_firmante_autorizado("proyecto-x", ingeniero.clave_publica_hex());

let (evento, firma) = ingeniero
    .crear_evento_archivo(b"plano.dwg", "proyecto-x", None)
    .unwrap();
let sello = notario.sellar_evento(&evento, &firma, &ingeniero.clave_publica()).unwrap();
let reporte = verificar_sello(&sello, &notario.clave_publica_hex(), None).unwrap();
assert!(reporte.todo_valido);
```

Tras `umbral_ruptura` intentos fallidos el notario entra en
**enfriamiento temporal** (`enfriamiento_ms`, def. 30 s): deja de
emitir sellos aceptados y se recupera solo al expirar (conatus 1.0,
0 fallos). Nunca es un cerrojo irreversible: un error transitorio o
de validación no envenena el proceso.

## Uso rápido — sidecar

```bash
cd sidecar
cargo build
# Demo en local (claves efímeras + token efímero por sesión):
CSG_MODO=demo ./target/debug/csg-sidecar
```

Para uso real, ver `docs/CONFIGURACION.md`. Resumen:

```bash
export CSG_MODO=real
export CSG_NOTARIO_KEY_FILE=$HOME/csg-secretos/notario.txt
export CSG_FIRMANTE_KEY_FILE=$HOME/csg-secretos/firmante.txt
export CSG_MASTER_KEY_FILE=$HOME/csg-secretos/maestra.txt
export CSG_DATA_DIR=$HOME/csg-secretos/datos-notario
export CSG_API_TOKEN_FILE=$HOME/csg-secretos/token.txt
./target/release/csg-sidecar
```

Endpoints (`/healthz` sin token; todo `/v1/*` con
`Authorization: Bearer <CSG_API_TOKEN>`):

| Método | Ruta | Descripción |
|---|---|---|
| GET | `/healthz` | Sondeo de vida |
| GET | `/v1/status` | Estado del notario, conatus, enfriamiento, total de sellos |
| POST | `/v1/seal` | Sella contenido (`content_base64`) |
| POST | `/v1/verify` | Verifica sello contra la clave del notario configurado |
| POST | `/v1/attest/orcid` | Nombre público de un ORCID iD (ejemplo, feature `attest`) |
| POST | `/v1/attest/arxiv` | Metadatos de un paper arXiv (ejemplo, feature `attest`) |
| POST | `/v1/seal-attributed` | Sella con atribución ORCID/arXiv verificada |

La verificación en vivo completa (seal/verify/replay/otro notario/
enfriamiento/CORS/token/persistencia cifrada/attest) está en
`scripts/verificar-en-vivo.sh`.

## Decisiones de diseño (Arturo, 2026-12-06)

1. **Autenticación (`CSG_API_TOKEN`).** Token opcional pero exigible
   en modo red: fuera de 127.0.0.1 sin token explícito el sidecar no
   arranca; en local sin token genera uno efímero por sesión, solo
   para el proceso lanzador (stderr). Como librería no hay HTTP ni
   tokens.
2. **Persistencia (`CSG_DATA_DIR`).** Explícita por ruta: con ella,
   cadena, anti-replay, autorizados, conatus y damage_log se guardan
   **cifrados** (AES-256-GCM; exige clave maestra) y sobreviven al
   reinicio. Sin ella, modo **efímero explícito**: nada se escribe en
   disco. Nunca hay escritura silenciosa e insegura por omisión.
3. **CORS (`CSG_CORS_ORIGIN`).** Sin CORS por defecto (nada de `*`).
   Solo orígenes explícitos, comparación exacta.
4. **Enfriamiento, no ruptura irreversible.** Tras el umbral, 503 con
   `retry_after_ms` y auto-recuperación. Los errores de validación
   (400) no cuentan como fallos de conatus.

ORCID/arXiv es SOLO un ejemplo de uso abierto, genérico, opcional e
intercambiable (APIs públicas sin llave, sin plataforma fija ni
KMS/HSM de ninguna empresa): la atribución va en
`Evento.metadatos`, firmada. Sin la feature `attest` (`cargo build
--no-default-features`) el sidecar compila sin esa integración y
`/v1/seal` y `/v1/verify` siguen igual.

## Licencia

Este repositorio se distribuye bajo la **Elastic License 2.0** (ELv2).
Consulte el archivo [LICENSE](LICENSE) para el texto completo.

Resumen de limitaciones ELv2:
- No ofrecer el software a terceros como servicio alojado/gestionado.
- No eludir funcionalidad de claves de licencia ni ocultar avisos.
- No eliminar avisos de licencia o copyright.

## Seguridad

- No suba claves maestras ni tokens de acceso a este repositorio.
- Las claves viven fuera del repo, en variables de entorno o archivos
  0600 del usuario (o un gestor de secretos genérico, opcional).
- La clave maestra del damage_log debe residir fuera del token.
