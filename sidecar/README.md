# CSG Sello sidecar (Rust)

Sidecar HTTP fino sobre el crate real `sello_integridad`
(`NotarioProtegido` + `Firmante`, Ed25519 + SHA3-256). Es la
implementación en Rust del sidecar que TDCP espera en `CSG_SEAL_URL`
(la referencia en Python vive en
`tdcp/server/csg-sidecar/main.py`); el cliente es
`tdcp/src/protection/csg-client.ts`.

No reimplementa criptografía: el sellado y la verificación los hace el
crate. Este binario solo traduce entre HTTP/JSON y el crate, con HTTP
en std (`TcpListener` + parseo manual, sin dependencias de red para
el servidor; el cliente ORCID/arXiv usa std + rustls).

El sidecar es el **adaptador de transporte opcional**: la lógica
criptográfica vive en el crate `sello_integridad` y se puede usar
directa como librería Rust (sin HTTP ni tokens). La seguridad del
transporte HTTP (token, CORS, persistencia) se configura explícita
por entorno; ver `../docs/CONFIGURACION.md`.

## Compilar

```bash
cd sidecar
cargo build --release          # o: cargo build (debug)
```

Sin red, con las dependencias ya en la caché local de cargo:

```bash
cargo build --release --offline
```

## Levantar

```bash
# desde sidecar/ — modo demo en local (claves efímeras, token efímero):
CSG_MODO=demo ./target/debug/csg-sidecar
```

Por defecto escucha solo en loopback: `http://127.0.0.1:8010`.
Apunta TDCP a él:

```bash
export CSG_SEAL_URL=http://127.0.0.1:8010
export VITE_CSG_SEAL_URL=http://127.0.0.1:8010
```

Para uso real, ver `../docs/CONFIGURACION.md`: claves por entorno
(`CSG_NOTARIO_KEY_HEX/_FILE`, `CSG_FIRMANTE_KEY_HEX/_FILE`,
`CSG_MASTER_KEY_HEX/_FILE`), token (`CSG_API_TOKEN`) y persistencia
cifrada (`CSG_DATA_DIR`).

Variables de entorno:

| Variable | Defecto | Descripción |
|---|---|---|
| `CSG_HOST` | `127.0.0.1` | Interfaz de escucha |
| `CSG_PORT` | `8010` | Puerto |
| `CSG_NOTARIO_NAME` | `CSG-Notario` | Nombre del notario |
| `CSG_PROJECTS` | `tdcp` | Proyectos autorizados (lista separada por comas) |
| `CSG_UMBRAL_RUPTURA` | `8` | Fallos que activan el enfriamiento temporal |
| `CSG_FACTOR_ENDURECIMIENTO` | `1.5` | Factor de conatus por fallo |
| `CSG_RETARDO_BASE_MS` | `50` | Retardo base de conatus (ms) |
| `CSG_ENFRIAMIENTO_MS` | `30000` | Duración del enfriamiento tras el umbral (ms) |
| `CSG_API_TOKEN` / `CSG_API_TOKEN_FILE` | — | Token para `/v1/*` (`Authorization: Bearer <token>`). Obligatorio fuera de 127.0.0.1; en local sin token se genera uno efímero por sesión |
| `CSG_CORS_ORIGIN` | — | Orígenes CORS permitidos (comas). Sin él no hay CORS |
| `CSG_DATA_DIR` | — | Persistencia cifrada (exige `CSG_MASTER_KEY_HEX/_FILE`). Sin él, modo efímero explícito |

## Endpoints

| Método | Ruta | Cuerpo / Respuesta |
|---|---|---|
| GET | `/healthz` | `{ ok, service, notario, estructura_rota, enfriamiento_ms, version }` (sin token) |
| GET | `/v1/status` | `{ notario_name, notario_pub, firmante_pub, chain_tip, conatus, estructura_rota, enfriamiento_ms, intentos_fallidos, total_sellos }` |
| POST | `/v1/seal` | `{ content_base64, label?, attributes?, proyecto_id?, evento_id? }` → sello `csg.sello.v1` |
| POST | `/v1/verify` | `{ content_base64, sello }` → `{ todo_valido, checks { content_digest_match, cuerpo_no_alterado, firma_notario_valida, aceptado }, hash_contenido, schema }` |
| POST | `/v1/attest/orcid` | `{ orcid_id }` → `{ orcid_id, nombre }` (feature `attest`) |
| POST | `/v1/attest/arxiv` | `{ arxiv_id }` → `{ arxiv_id, titulo, autores, publicado, doi }` (feature `attest`) |
| POST | `/v1/seal-attributed` | Como `/v1/seal` + `orcid_id?` / `arxiv_id?` (feature `attest`) |

Todo `/v1/*` exige `Authorization: Bearer <CSG_API_TOKEN>`
(sin token o con token distinto: 401). `/healthz` queda abierto
como sondeo de vida.

El sello devuelto es el `Sello` del crate más el sobre
(`schema: "csg.sello.v1"`, `label`, `attributes`, `notario_pub`,
`developmentOnly: false`). `label` y `attributes` son campos de sobre:
se devuelven tal cual y **no** forman parte del cuerpo firmado, igual
que en el sidecar de referencia de TDCP.

## Probar a mano

```bash
# salud (sin token)
curl -s http://127.0.0.1:8010/healthz

# token efímero de la sesión (lo imprime el sidecar al arrancar por stderr):
TOKEN=$(grep -o 'token efímero de esta sesión, solo para el proceso lanzador: [0-9a-f]*' /tmp/sidecar.log | awk '{print $NF}')

# sellar ("aG9sYSBDU0c=" es base64 de "hola CSG")
curl -s -X POST http://127.0.0.1:8010/v1/seal \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"content_base64":"aG9sYSBDU0c=","label":"demo","proyecto_id":"tdcp"}' \
  | tee /tmp/sello.json

# verificar con el contenido original -> todo_valido: true
curl -s -X POST http://127.0.0.1:8010/v1/verify \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"content_base64\":\"aG9sYSBDU0c=\",\"sello\":$(cat /tmp/sello.json)}"

# verificar con contenido alterado ("aG9sYSBDU0ch" es "hola CSG!") -> todo_valido: false
curl -s -X POST http://127.0.0.1:8010/v1/verify \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"content_base64\":\"aG9sYSBDU0ch\",\"sello\":$(cat /tmp/sello.json)}"
```

## Tests

```bash
cd sidecar
cargo test --offline
```

El test de integración (`tests/seal_verify.rs`) levanta el binario
real en un puerto libre y comprueba: `/healthz` y `/v1/status`,
401 sin token y con token malo, CORS (nada por defecto, solo origen
explícito), `seal` (aceptado, `schema`, `hash_contenido` SHA3-256,
`label` / `attributes` eco), verificación independiente del sello
con el crate, `verify` OK con el contenido original, `verify` NO
válido con contenido alterado y con sello manipulado, `seal` sin
contenido → 400, replay del mismo `evento_id` → sello rechazado
(`razon: "replay_detectado"`), y enfriamiento temporal: tras el
umbral `/v1/seal` → 503 con `retry_after_ms` y se recupera solo
al expirar, sin que un 400 cuente como fallo.

## Comportamiento que conviene saber

- **Claves por usuario.** En modo real las claves del notario, del
  firmante y la maestra las configura el usuario por entorno; sin
  ellas el sidecar no arranca (código 2). En modo demo se generan
  claves efímeras que se pierden al reiniciar.
- **Autenticación.** Todo `/v1/*` exige el token. En local sin
  `CSG_API_TOKEN` se genera un token efímero por sesión y se muestra
  solo al proceso lanzador (stderr). Fuera de 127.0.0.1 sin token
  explícito el sidecar no arranca.
- **CORS.** Sin `CSG_CORS_ORIGIN` no hay ninguna cabecera CORS
  (nada de `*`). Con él, solo el origen exacto configurado recibe
  `Access-Control-Allow-Origin`.
- **Anti-replay.** Reutilizar un `evento_id` ya sellado devuelve un
  sello rechazado (`aceptado: false`, `razon: "replay_detectado"`). Sin
  `evento_id` el sidecar genera uno único por sellado.
- **Enfriamiento temporal (antes "ruptura").** Un `proyecto_id`
  fuera de `CSG_PROJECTS` devuelve un sello rechazado
  (`razon: "firmante_no_autorizado"`) y cuenta como fallo de conatus;
  tras `CSG_UMBRAL_RUPTURA` fallos la estructura entra en
  enfriamiento (`CSG_ENFRIAMIENTO_MS`, def. 30 s) y `/v1/seal`
  responde 503 con `retry_after_ms`; al expirar se recupera sola
  (conatus 1.0, 0 fallos). Un error de validación (400) nunca cuenta
  como fallo: no puede envenenar el proceso.
- **Verificación.** `/v1/verify` verifica contra la clave pública
  del notario configurado en este proceso (nunca contra la que trae
  el propio sello, salvo `CSG_PERMITIR_OTRO_NOTARIO=1` explícito).
  Un sello de otro notario da `firma_notario_valida: false`.
- **Cadena y persistencia.** Cada sello encadena sobre el
  `cuerpo_hash` anterior (`sello_anterior`). Con `CSG_DATA_DIR` la
  cadena, los autorizados, el anti-replay, el conatus y el damage_log
  se guardan CIFRADOS (AES-256-GCM, clave derivada de la maestra) y
  sobreviven al reinicio (directorio 0700, archivos 0600). Sin él,
  modo efímero explícito: todo vive en memoria y se pierde al
  reiniciar. `/v1/verify` no exige encadenamiento (igual que la
  referencia de TDCP: verifica contenido, cuerpo y firma).
- **Compatibilidad con la referencia Python.** El `cuerpo_hash` es el
  SHA3-256 del JSON canónico del cuerpo (7 campos, claves ordenadas),
  y la firma es Ed25519 sobre los bytes UTF-8 de ese hash hex: el
  mismo contrato que `sello_integridad::Sello`, así que un sello de
  este sidecar se verifica con el sidecar Python de TDCP y viceversa.
