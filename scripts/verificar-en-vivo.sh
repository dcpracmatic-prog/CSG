#!/usr/bin/env bash
# Verificación en vivo del sidecar CSG (solo sandbox / pruebas).
# Levanta el sidecar real con claves de PRUEBA generadas aquí mismo
# (nunca usar estas claves en producción) y comprueba con curl:
# healthz, token (401 sin token, 401 con token malo, 200 con token),
# CORS (nada por defecto, solo origen explícito), seal, verify
# (original y alterado), replay, sello de otro notario, enfriamiento
# temporal con auto-recuperación (503 + retry_after_ms, luego OK),
# persistencia CIFRADA al reiniciar (cadena + conatus), attest
# ORCID/arXiv (ejemplo abierto, APIs públicas) y seal-attributed.
#
# Uso: ./scripts/verificar-en-vivo.sh
# Al terminar con éxito borra el directorio de pruebas (claves,
# datos y sellos de prueba) para no dejar llaves huérfanas. Si algo
# falla, lo conserva para depurar e imprime su ruta.
set -u
cd "$(dirname "$0")/.." || exit 1

PORT_REAL=18010
PORT_OTRO=18011
PORT_FRIO=18012
PORT_CORS=18013
TESTDIR="${CSG_TEST_DIR:-/tmp/csg-vivo-$$}"
mkdir -p "$TESTDIR/secretos" "$TESTDIR/datos"
chmod 700 "$TESTDIR" "$TESTDIR/secretos"
TOKEN="token-vivo-prueba"
FALLOS=0

ok() { # ok <nombre> <condición en shell>
    if eval "$2"; then echo "PASS: $1"; else echo "FAIL: $1"; FALLOS=$((FALLOS+1)); fi
}
http() { # http <método> <puerto> <ruta> <cuerpo-json-o-vacío> [token: sí|no]
    local token="${5:-sí}"
    local args=(-s -m 15 -X "$1" "http://127.0.0.1:$2$3" -H 'Content-Type: application/json')
    if [ "$token" = "sí" ]; then args+=(-H "Authorization: Bearer $TOKEN"); fi
    if [ -n "${4:-}" ]; then args+=(-d "$4"); fi
    curl "${args[@]}"
}
http_cabeceras() { # como http, pero devuelve también las cabeceras
    local token="${5:-sí}"
    local args=(-s -D - -m 15 -o /dev/null -X "$1" "http://127.0.0.1:$2$3" -H 'Content-Type: application/json')
    if [ "$token" = "sí" ]; then args+=(-H "Authorization: Bearer $TOKEN"); fi
    if [ -n "${4:-}" ]; then args+=(-d "$4"); fi
    curl "${args[@]}"
}
esperar_salud() { # esperar_salud <puerto> <segundos>
    for _ in $(seq 1 "$2"); do
        if curl -s -m 2 "http://127.0.0.1:$1/healthz" | grep -q '"ok":true'; then return 0; fi
        sleep 1
    done
    return 1
}
matar() { kill "$1" 2>/dev/null; wait "$1" 2>/dev/null; true; }

export PATH="$HOME/.cargo/bin:$PATH"
echo "== construir =="
cargo build -q --manifest-path sidecar/Cargo.toml --bins || exit 1
BIN="$PWD/sidecar/target/debug/csg-sidecar"
GEN="$PWD/sidecar/target/debug/csg-generar-clave"

echo "== generar 3 claves de PRUEBA =="
for rol in notario firmante maestra; do
    "$GEN" 2> "$TESTDIR/secretos/$rol.txt" 1> "$TESTDIR/secretos/$rol.pub.txt"
    chmod 600 "$TESTDIR/secretos/$rol.txt"
done
ok "claves de prueba de 64 hex" "[ \$(wc -c < \"$TESTDIR/secretos/notario.txt\") -eq 65 ]"

echo "== modo real sin claves debe salir con código 2 =="
CSG_MODO=real CSG_HOST=127.0.0.1 CSG_PORT=18019 "$BIN" 2>/dev/null
ok "real sin claves sale con 2" "[ $? -eq 2 ]"

echo "== CSG_DATA_DIR sin clave maestra debe salir con código 2 =="
CSG_MODO=real CSG_HOST=127.0.0.1 CSG_PORT=18019 CSG_DATA_DIR="$TESTDIR/datos2" \
  CSG_NOTARIO_KEY_FILE="$TESTDIR/secretos/notario.txt" \
  CSG_FIRMANTE_KEY_FILE="$TESTDIR/secretos/firmante.txt" "$BIN" 2>/dev/null
ok "data_dir sin master sale con 2" "[ $? -eq 2 ]"

echo "== fuera de loopback sin token debe salir con código 2 =="
CSG_MODO=demo CSG_HOST=0.0.0.0 CSG_PORT=18019 "$BIN" 2>/dev/null
ok "no-loopback sin token sale con 2" "[ $? -eq 2 ]"

echo "== token efímero en local sin token: arranca y el token de stderr sirve =="
CSG_MODO=demo CSG_HOST=127.0.0.1 CSG_PORT=18018 CSG_RETARDO_BASE_MS=0 "$BIN" > "$TESTDIR/efimero.log" 2>&1 &
PID_EFIMERO=$!
esperar_salud 18018 15
TOKEN_EFIMERO=$(grep -o "token efímero de esta sesión, solo para el proceso lanzador: [0-9a-f]*" "$TESTDIR/efimero.log" | awk '{print $NF}')
ok "token efímero impreso en stderr" "[ -n \"$TOKEN_EFIMERO\" ]"
RESP_EFIMERO=$(curl -s -m 5 "http://127.0.0.1:18018/v1/status" -H "Authorization: Bearer $TOKEN_EFIMERO")
ok "token efímero autentica /v1/status" "echo '$RESP_EFIMERO' | grep -q '\"notario_name\"'"
matar $PID_EFIMERO

echo "== levantar sidecar real (puerto $PORT_REAL) =="
CSG_MODO=real CSG_HOST=127.0.0.1 CSG_PORT=$PORT_REAL CSG_NOTARIO_NAME=Test-Notario \
  CSG_PROJECTS=tdcp,csg CSG_RETARDO_BASE_MS=0 CSG_API_TOKEN="$TOKEN" \
  CSG_NOTARIO_KEY_FILE="$TESTDIR/secretos/notario.txt" \
  CSG_FIRMANTE_KEY_FILE="$TESTDIR/secretos/firmante.txt" \
  CSG_MASTER_KEY_FILE="$TESTDIR/secretos/maestra.txt" \
  CSG_DATA_DIR="$TESTDIR/datos" \
  "$BIN" > "$TESTDIR/real.log" 2>&1 &
PID_REAL=$!
trap 'kill $PID_REAL $PID_OTRO $PID_FRIO $PID_CORS 2>/dev/null; true' EXIT
esperar_salud $PORT_REAL 15
ok "healthz real" "curl -s -m 5 http://127.0.0.1:$PORT_REAL/healthz | grep -q '\"ok\":true'"
ok "status real" "curl -s -m 5 http://127.0.0.1:$PORT_REAL/v1/status -H 'Authorization: Bearer $TOKEN' | grep -q '\"notario_name\":\"Test-Notario\"'"

echo "== autenticación =="
SIN_TOKEN=$(http GET $PORT_REAL /v1/status "" no)
ok "sin token -> 401" "echo '$SIN_TOKEN' | grep -q '\"error\"'"
CODIGO_MALO=$(curl -s -o /dev/null -w "%{http_code}" -m 5 "http://127.0.0.1:$PORT_REAL/v1/status" -H "Authorization: Bearer token-malo")
ok "token malo -> 401" "[ \"$CODIGO_MALO\" = \"401\" ]"
CODIGO_HEALTHZ=$(curl -s -o /dev/null -w "%{http_code}" -m 5 "http://127.0.0.1:$PORT_REAL/healthz")
ok "healthz sin token -> 200" "[ \"$CODIGO_HEALTHZ\" = \"200\" ]"

echo "== CORS: sin CSG_CORS_ORIGIN no hay cabecera =="
CAB=$(http_cabeceras GET $PORT_REAL /v1/status "" sí)
ok "sin CORS no hay Allow-Origin" "! echo '$CAB' | grep -qi 'access-control-allow-origin'"

echo "== seal / verify =="
SELLO=$(http POST $PORT_REAL /v1/seal '{"content_base64":"aG9sYSBDU0c=","label":"vivo","proyecto_id":"tdcp"}')
echo "$SELLO" > "$TESTDIR/sello.json"
ok "seal aceptado" "echo '$SELLO' | grep -q '\"aceptado\":true'"
VER=$(http POST $PORT_REAL /v1/verify "{\"content_base64\":\"aG9sYSBDU0c=\",\"sello\":$(cat "$TESTDIR/sello.json")}")
ok "verify original todo_valido" "echo '$VER' | grep -q '\"todo_valido\":true'"
VER_ALT=$(http POST $PORT_REAL /v1/verify "{\"content_base64\":\"aG9sYSBDU0ch\",\"sello\":$(cat "$TESTDIR/sello.json")}")
ok "verify alterado todo_valido=false" "echo '$VER_ALT' | grep -q '\"todo_valido\":false'"

echo "== replay =="
REP='{"content_base64":"cmVwbGF5","proyecto_id":"tdcp","evento_id":"evt-vivo-1"}'
http POST $PORT_REAL /v1/seal "$REP" > /dev/null
REP2=$(http POST $PORT_REAL /v1/seal "$REP")
ok "replay rechazado" "echo '$REP2' | grep -q '\"razon\":\"replay_detectado\"'"

echo "== sello de otro notario =="
CSG_MODO=demo CSG_HOST=127.0.0.1 CSG_PORT=$PORT_OTRO CSG_RETARDO_BASE_MS=0 CSG_API_TOKEN="$TOKEN" "$BIN" > "$TESTDIR/otro.log" 2>&1 &
PID_OTRO=$!
esperar_salud $PORT_OTRO 15
SELLO_OTRO=$(http POST $PORT_OTRO /v1/seal '{"content_base64":"aG9sYSBDU0c=","proyecto_id":"tdcp"}')
VER_OTRO=$(http POST $PORT_REAL /v1/verify "{\"content_base64\":\"aG9sYSBDU0c=\",\"sello\":$SELLO_OTRO}")
ok "sello de otro notario NO válido aquí" "echo '$VER_OTRO' | grep -q '\"todo_valido\":false'"
ok "sello de otro notario firma_no_valida" "echo '$VER_OTRO' | grep -q '\"firma_notario_valida\":false'"
matar $PID_OTRO

echo "== enfriamiento temporal (instancia aparte, umbral 3, 2 s) =="
CSG_MODO=demo CSG_HOST=127.0.0.1 CSG_PORT=$PORT_FRIO CSG_RETARDO_BASE_MS=0 CSG_API_TOKEN="$TOKEN" \
  CSG_UMBRAL_RUPTURA=3 CSG_ENFRIAMIENTO_MS=2000 "$BIN" > "$TESTDIR/frio.log" 2>&1 &
PID_FRIO=$!
esperar_salud $PORT_FRIO 15
# 400 de validación antes: no debe contar como fallo.
http POST $PORT_FRIO /v1/seal '{}' > /dev/null
FALLOS_0=$(http GET $PORT_FRIO /v1/status | python3 -c "import sys,json;print(json.load(sys.stdin)['intentos_fallidos'])")
ok "validación 400 no cuenta (intentos 0)" "[ \"$FALLOS_0\" = \"0\" ]"
for i in 1 2 3; do
  B64_MALO=$(printf "malo%s" "$i" | base64 -w0)
  http POST $PORT_FRIO /v1/seal "{\"content_base64\":\"$B64_MALO\",\"proyecto_id\":\"ajeno\",\"evento_id\":\"e-frio-$i\"}" > /dev/null
done
FRIO_503=$(http POST $PORT_FRIO /v1/seal '{"content_base64":"YnVlbm8=","proyecto_id":"tdcp","evento_id":"e-frio-ok"}')
ok "tras umbral: 503 con retry_after_ms" "echo '$FRIO_503' | grep -q '\"retry_after_ms\"'"
sleep 3
FRIO_OK=$(http POST $PORT_FRIO /v1/seal '{"content_base64":"YnVlbm8=","proyecto_id":"tdcp","evento_id":"e-frio-ok2"}')
ok "tras enfriamiento se recupera solo" "echo '$FRIO_OK' | grep -q '\"aceptado\":true'"
matar $PID_FRIO

echo "== CORS con origen explícito (instancia aparte) =="
CSG_MODO=demo CSG_HOST=127.0.0.1 CSG_PORT=$PORT_CORS CSG_RETARDO_BASE_MS=0 CSG_API_TOKEN="$TOKEN" \
  CSG_CORS_ORIGIN="https://app.ejemplo.test" "$BIN" > "$TESTDIR/cors.log" 2>&1 &
PID_CORS=$!
esperar_salud $PORT_CORS 15
CAB_OK=$(curl -s -D - -m 5 -o /dev/null "http://127.0.0.1:$PORT_CORS/v1/status" -H "Authorization: Bearer $TOKEN" -H "Origin: https://app.ejemplo.test")
ok "origen permitido recibe Allow-Origin" "echo '$CAB_OK' | grep -q 'Access-Control-Allow-Origin: https://app.ejemplo.test'"
CAB_OTRO=$(curl -s -D - -m 5 -o /dev/null "http://127.0.0.1:$PORT_CORS/v1/status" -H "Authorization: Bearer $TOKEN" -H "Origin: https://otro.test")
ok "otro origen no recibe CORS" "! echo '$CAB_OTRO' | grep -qi 'access-control-allow-origin'"
matar $PID_CORS

echo "== attest ORCID / arXiv (ejemplo abierto, APIs públicas; datos FICTICIOS) =="
# Josiah Carberry es la persona ficticia de prueba oficial de ORCID:
# su registro SÍ lo sirve la API pública (200, "Josiah Carberry").
# El paper 9912.99999 es ficticio y NO existe en arXiv: la API devuelve
# 0 resultados y el sidecar debe responder 502 sin sellar (cierre
# correcto, no un fallo del módulo). Lo que se prueba en vivo es el
# flujo y el cierre; el parseo se prueba con fixtures sintéticos
# locales en `cargo test`. Nunca se llama a la API con datos reales.
ORCID=$(http POST $PORT_REAL /v1/attest/orcid '{"orcid_id":"0000-0002-1825-0097"}')
ok "attest orcid ejemplo ficticio (Carberry)" "echo '$ORCID' | grep -q 'Josiah Carberry'"
ORCID_MALO=$(http POST $PORT_REAL /v1/attest/orcid '{"orcid_id":"0000-0002-1825-0098"}')
ok "attest orcid con dígito malo -> 400" "echo '$ORCID_MALO' | grep -q 'error'"
ARXIV=$(http POST $PORT_REAL /v1/attest/arxiv '{"arxiv_id":"9912.99999"}')
ok "attest arxiv ficticio -> 502 sin sellar (no existe)" "echo '$ARXIV' | grep -q 'error'"
SELL_AT=$(http POST $PORT_REAL /v1/seal-attributed '{"content_base64":"aG9sYSBDU0c=","proyecto_id":"tdcp","orcid_id":"0000-0002-1825-0097"}')
ok "seal-attributed con ORCID ficticio aceptado" "echo '$SELL_AT' | grep -q '\"aceptado\":true'"
VER_AT=$(http POST $PORT_REAL /v1/verify "{\"content_base64\":\"aG9sYSBDU0c=\",\"sello\":$SELL_AT}")
ok "verify de seal-attributed" "echo '$VER_AT' | grep -q '\"todo_valido\":true'"
SELL_AT_FICT=$(http POST $PORT_REAL /v1/seal-attributed '{"content_base64":"aG9sYSBDU0c=","proyecto_id":"tdcp","orcid_id":"0000-0002-1825-0097","arxiv_id":"9912.99999"}')
ok "seal-attributed con paper ficticio -> 502 sin sellar" "echo '$SELL_AT_FICT' | grep -q 'error'"

echo "== persistencia CIFRADA: reiniciar con las mismas claves y datos =="
TOTAL_ANTES=$(http GET $PORT_REAL /v1/status | python3 -c "import sys,json;print(json.load(sys.stdin)['total_sellos'])")
INTENTOS_ANTES=$(http GET $PORT_REAL /v1/status | python3 -c "import sys,json;print(json.load(sys.stdin)['intentos_fallidos'])")
ok "formato del almacén es cifrado-v1" "[ \"\$(cat $TESTDIR/datos/formato)\" = \"cifrado-v1\" ]"
ok "sellos.dat no tiene nada en claro" "! grep -q 'evt-vivo-1' $TESTDIR/datos/sellos.dat"
ok "directorio datos 0700" "[ \"\$(stat -c %a $TESTDIR/datos)\" = \"700\" ]"
ok "sellos.dat 0600" "[ \"\$(stat -c %a $TESTDIR/datos/sellos.dat)\" = \"600\" ]"
matar $PID_REAL
CSG_MODO=real CSG_HOST=127.0.0.1 CSG_PORT=$PORT_REAL CSG_NOTARIO_NAME=Test-Notario \
  CSG_PROJECTS=tdcp,csg CSG_RETARDO_BASE_MS=0 CSG_API_TOKEN="$TOKEN" \
  CSG_NOTARIO_KEY_FILE="$TESTDIR/secretos/notario.txt" \
  CSG_FIRMANTE_KEY_FILE="$TESTDIR/secretos/firmante.txt" \
  CSG_MASTER_KEY_FILE="$TESTDIR/secretos/maestra.txt" \
  CSG_DATA_DIR="$TESTDIR/datos" \
  "$BIN" > "$TESTDIR/real2.log" 2>&1 &
PID_REAL=$!
trap 'kill $PID_REAL 2>/dev/null; true' EXIT
esperar_salud $PORT_REAL 15
TOTAL_DESPUES=$(http GET $PORT_REAL /v1/status | python3 -c "import sys,json;print(json.load(sys.stdin)['total_sellos'])")
INTENTOS_DESPUES=$(http GET $PORT_REAL /v1/status | python3 -c "import sys,json;print(json.load(sys.stdin)['intentos_fallidos'])")
ok "cadena sobrevive al reinicio (total_sellos $TOTAL_ANTES -> $TOTAL_DESPUES)" "[ \"$TOTAL_ANTES\" = \"$TOTAL_DESPUES\" ] && [ \"$TOTAL_DESPUES\" -gt 0 ]"
ok "conatus sobrevive al reinicio (intentos $INTENTOS_ANTES -> $INTENTOS_DESPUES)" "[ \"$INTENTOS_ANTES\" = \"$INTENTOS_DESPUES\" ]"
REP3=$(http POST $PORT_REAL /v1/seal "$REP")
ok "replay viejo sigue rechazado tras reinicio" "echo '$REP3' | grep -q '\"razon\":\"replay_detectado\"'"
VER_VIEJO=$(http POST $PORT_REAL /v1/verify "{\"content_base64\":\"aG9sYSBDU0c=\",\"sello\":$(cat "$TESTDIR/sello.json")}")
ok "sello viejo sigue verificando tras reinicio" "echo '$VER_VIEJO' | grep -q '\"todo_valido\":true'"

matar $PID_REAL
echo "== resultado: $FALLOS fallos =="
if [ "$FALLOS" -eq 0 ]; then
  echo "Limpieza: se borra el directorio de pruebas $TESTDIR (claves y datos de prueba)."
  rm -rf "$TESTDIR"
else
  echo "Se conserva el directorio de pruebas para depurar: $TESTDIR"
fi
[ "$FALLOS" -eq 0 ]
