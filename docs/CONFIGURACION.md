# Configuración de secretos por usuario + ORCID / arXiv

> Aclaración de Arturo (2026-12-06): ORCID/arXiv es SOLO un
> ejemplo de uso abierto de CSG, no una función fijada a una
> plataforma ni a un KMS/HSM de ninguna empresa. Es genérico,
> opcional e intercambiable (APIs públicas sin llave, sin vendor):
> cualquier usuario puede usarlo, sustituirlo o quitarlo sin romper
> el sello. Lo mismo para los secretos: configuración por entorno
> del usuario, sin KMS/HSM obligatorio.
>
> Cómo quitar la integración: `cargo build --no-default-features`
> (sin la feature `attest`), o borrar `sidecar/src/attest.rs`,
> `sidecar/src/identidad_http.rs`, la feature `attest` de
> `sidecar/Cargo.toml` y las rutas `/v1/attest/*` y
> `/v1/seal-attributed`. `/v1/seal` y `/v1/verify` siguen igual.

Guía para cualquier usuario del sidecar. En simple:
cada usuario tiene SU clave, la guarda fuera del repo, y el sidecar
la lee al arrancar. Sin clave configurada, en modo real el sidecar
no arranca (falla con un mensaje claro); en modo demo arranca con
claves efímeras que se pierden al reiniciar.

Principio general (Arturo, 2026-12-06): no se asume que quien
escribe el código opera el servidor. El núcleo (`sello_integridad`)
es una librería autocontenida sin HTTP ni tokens; el sidecar es el
adaptador de transporte opcional, con valores por defecto seguros:
sin CORS `*`, sin envenenamiento global permanente en 503, con
autenticación cuando hay transporte HTTP.

## 1. Generar tu par de claves (una sola vez)

```bash
cd sidecar
cargo run --bin csg-generar-clave 2>mi-clave-privada.txt
chmod 600 mi-clave-privada.txt
```

La clave **pública** sale por stdout (es la que se registra y se
publica). La clave **privada** sale por stderr, una sola línea de
64 hex, y queda en `mi-clave-privada.txt`. No la subas a GitHub, no
la pegues en un chat, no la imprimas en logs. Si se filtra, genera
otra y revoca la anterior (`revocar_firmante_autorizado` en el
crate).

Necesitas hasta tres claves distintas (no reutilizar la misma para
todo):

| Clave | Variable / archivo | Para qué |
|---|---|---|
| Notario | `CSG_NOTARIO_KEY_HEX` / `CSG_NOTARIO_KEY_FILE` | Firmar los sellos |
| Firmante | `CSG_FIRMANTE_KEY_HEX` / `CSG_FIRMANTE_KEY_FILE` | Firmar los eventos (el autor) |
| Maestra | `CSG_MASTER_KEY_HEX` / `CSG_MASTER_KEY_FILE` | Cifrar el damage_log y el almacén persistente (AES-GCM + Argon2id) |

Cada una es 64 caracteres hexadecimales (32 bytes). El archivo
debe tener permisos `0600`; si tiene permisos abiertos, el sidecar
se niega a leerlo (salvo `CSG_PERMITIR_PERMISOS_ABIERTOS=1`, solo
en pruebas). Repetir el generador una vez por clave: cada ejecución
da un par distinto.

## 2. Arrancar el sidecar con tus claves

```bash
export CSG_MODO=real
export CSG_NOTARIO_KEY_FILE=$HOME/csg-secretos/notario.txt
export CSG_FIRMANTE_KEY_FILE=$HOME/csg-secretos/firmante.txt
export CSG_MASTER_KEY_FILE=$HOME/csg-secretos/maestra.txt
export CSG_DATA_DIR=$HOME/csg-secretos/datos-notario
export CSG_API_TOKEN_FILE=$HOME/csg-secretos/token.txt
./target/release/csg-sidecar
```

Si falta una clave, verás algo como:

```
[CSG] secretos: falta secreto: CSG_NOTARIO_KEY_HEX (o CSG_NOTARIO_KEY_FILE)
no está configurado. Genera una clave con `csg-generar-clave`...
```

Y el proceso termina con código 2, en vez de arrancar con una
identidad inventada que nadie puede verificar después.

## 3. Autenticación HTTP (`CSG_API_TOKEN`)

Todo `/v1/*` exige `Authorization: Bearer <token>` (comparación en
tiempo constante). `/healthz` queda abierto como sondeo de vida.

| Caso | Qué pasa |
|---|---|
| `CSG_API_TOKEN` o `CSG_API_TOKEN_FILE` configurado | Se usa ese token (el archivo gana sobre la variable). |
| Sin token y host local (`127.0.0.1`, `::1`, `localhost`) | Se genera un token **efímero por sesión** (32 bytes de `/dev/urandom`) y se muestra SOLO al proceso lanzador por stderr. Se pierde al parar el proceso; nunca se guarda en disco. |
| Sin token y host no local (`0.0.0.0`, IP pública, …) | El sidecar **no arranca** (código 2, mensaje claro). |

Sin token o con token distinto: 401. Como librería (sin HTTP) no
hay tokens: la seguridad depende del proceso llamador.

## 4. Persistencia (`CSG_DATA_DIR`)

Explícita por ruta. Dos modos, sin medias tintas:

| Caso | Qué pasa |
|---|---|
| `CSG_DATA_DIR` configurado | Persistencia **cifrada**: cadena de sellos, anti-replay, autorizados, conatus y damage_log se guardan con AES-256-GCM (clave derivada de la maestra con Argon2id) y sobreviven al reinicio. Directorio 0700, archivos 0600. **Exige `CSG_MASTER_KEY_HEX/_FILE`**: sin ella el sidecar no arranca (código 2). Con otra clave maestra, la apertura falla (los registros no descifran): nunca se continúa la cadena de otro notario en silencio. |
| Sin `CSG_DATA_DIR` | Modo **efímero explícito**: cadena, anti-replay, conatus y damage_log viven solo en memoria y se pierden al reiniciar. El sidecar lo avisa por stderr al arrancar. Nunca hay escritura silenciosa e insegura por omisión. |

Para pruebas y funciones puras: directorio temporal (`mktemp -d`)
o estado efímero, sin contaminar ni dejar llaves huérfanas. El
guion `scripts/verificar-en-vivo.sh` genera claves de prueba,
verifica, y borra el directorio temporal al terminar con éxito.

El estado inyectable es también un objeto: en la librería,
`AlmacenSellos::abrir` (texto, solo pruebas) y
`AlmacenSellos::abrir_cifrado(dir, master)` (uso real), y
`NotarioPersistente::abrir_cifrado`.

## 5. CORS (`CSG_CORS_ORIGIN`)

Sin CORS por defecto: ninguna respuesta lleva
`Access-Control-Allow-Origin` (nada de `*`).

```bash
# Solo este origen exacto recibe la cabecera:
export CSG_CORS_ORIGIN=https://app.ejemplo.com
# Varios, separados por comas:
export CSG_CORS_ORIGIN=https://app.ejemplo.com,https://admin.ejemplo.com
```

Comparación exacta del `Origin`, sin comodines. Un origen no
listado no recibe cabecera CORS (la petición sigue su curso normal
para clientes no-navegador; el navegador es quien bloquea).

## 6. Enfriamiento temporal (antes "ruptura")

Tras `CSG_UMBRAL_RUPTURA` fallos (def. 8), la estructura entra en
enfriamiento (`CSG_ENFRIAMIENTO_MS`, def. 30 000 ms): `/v1/seal`
responde 503 con `retry_after_ms`. Al expirar, se recupera SOLA
(conatus 1.0, 0 fallos). Nunca es un cerrojo global irreversible:
un error transitorio o de validación no envenena el proceso hasta
el reinicio.

- Un error de validación (400: JSON inválido, base64 inválido, falta
  `content_base64`) **no cuenta** como fallo de conatus.
- Durante el enfriamiento los fallos no se cuentan ni lo alargan:
  es una ventana fija, no un cerrojo que el atacante pueda extender.
- El estado de protección (conatus + enfriamiento + damage_log) se
  persiste cifrado con `CSG_DATA_DIR` y se restaura al reiniciar; si
  el enfriamiento guardado ya expiró, se recupera en el acto.
- Recuperación inmediata fuera de banda: `reset_recuperacion()` en
  la librería (requiere acceso privilegiado al proceso).

## 7. ORCID: ligar tu identidad al sello

Tu ORCID iD es público, no es un secreto. Como ejemplo FICTICIO
se usa el de Josiah Carberry, la persona ficticia de prueba oficial
de ORCID (no es una persona real): `0000-0002-1825-0097`. Pon aquí
tu propio ORCID iD; nunca el de otra persona real.

```bash
# Solo comprobar que existe y qué nombre público trae:
curl -s -X POST http://127.0.0.1:8010/v1/attest/orcid \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"orcid_id":"0000-0002-1825-0097"}'
# -> {"orcid_id":"0000-0002-1825-0097","nombre":"Josiah Carberry"}
```

Para sellar un contenido con tu ORCID:

```bash
curl -s -X POST http://127.0.0.1:8010/v1/seal-attributed \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"content_base64":"aG9sYSBDU0c=","orcid_id":"0000-0002-1825-0097","proyecto_id":"mi-proyecto"}'
```

La atribución queda en `Evento.metadatos` (`orcid_id`,
`autor_nombre`), firmada por el firmante. NO queda en
`label`/`attributes`: esos campos son sobre sin firmar y
cualquiera puede cambiarlos sin invalidar el sello.

Nota: la API de ORCID exige el id **con guiones** (sin guiones
devuelve 404). El cliente usa la forma con guiones.

Qué prueba y qué no prueba, en simple:

- Prueba: ese sello lo firmó la clave del firmante, y en el
  momento del sellado ORCID decía que ese iD existe con ese nombre.
- NO prueba: que el firmante sea esa persona. ORCID no autentica
  quién firmó. Para eso, el autor publica su clave pública en su
  perfil ORCID / en su paper, fuera de banda.

## 8. arXiv: sellar un paper con sus metadatos

```bash
# Solo traer los metadatos:
curl -s -X POST http://127.0.0.1:8010/v1/attest/arxiv \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"arxiv_id":"9912.99999"}'
# -> 502 con {"error": ...}: ese id ficticio no existe en arXiv.
# Es el cierre correcto, no un fallo del módulo. Con el id de un
# paper real (puesto por el usuario) la respuesta trae sus metadatos:
# {"arxiv_id":"...","titulo":"...","autores":[...],"publicado":"...","doi":null}

# Sellar el contenido (p. ej. el PDF) con el paper ligado
# (con el id ficticio dará 502 sin sellar; con un id real, sella):
curl -s -X POST http://127.0.0.1:8010/v1/seal-attributed \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"content_base64":"<base64 del PDF>","arxiv_id":"9912.99999","proyecto_id":"mi-proyecto"}'
```

Los metadatos quedan en `Evento.metadatos` (`arxiv_id`,
`arxiv_titulo`, `arxiv_autores`, `arxiv_publicado`, `arxiv_doi`),
firmados. El sidecar trae los metadatos de
`https://export.arxiv.org/api/query?id_list=...` (sin llave) y
espera ~3 s entre llamadas, como pide arXiv. El `arxiv_id`
devuelto lleva la versión que arXiv sirve (si la hay); un paper
sin DOI devuelve `doi: null`, no inventado. El id `9912.99999`
de los ejemplos es FICTICIO (no existe ningún paper con ese id):
solo ilustra el formato.

## 9. Verificar después (un tercero, sin el sidecar)

1. Pedir el `Sello` + el `Evento` original (con sus metadatos).
2. Re-canonicalizar el evento y verificar la firma del firmante
   con su clave pública (`verificar_sello` del crate para el sello,
   y la firma del evento para los metadatos).
3. Volver a leer ORCID (`GET https://pub.orcid.org/v3.0/{id}/person`,
   `Accept: application/json`) y arXiv
   (`GET https://export.arxiv.org/api/query?id_list={id}`) y
   comparar nombre / título / autores con los metadatos del evento.
4. Si algo cambió en ORCID/arXiv desde el sellado, eso no invalida
   el sello: el sello atestigua lo que había en el momento del
   sellado, no lo que hay hoy. Guardar la respuesta de ORCID/arXiv
   junto al sello si se quiere prueba del momento.
