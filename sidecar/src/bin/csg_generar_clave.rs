//! Genera un par Ed25519 nuevo: pública por stdout, privada por stderr.
//! Guardar la privada en un archivo 0600 o en un gestor de secretos.
//! Uso: `cargo run --bin csg-generar-clave 2>clave-privada.txt`
use sello_integridad::secretos::generar_par_hex;

fn main() {
    let (privada, publica) = generar_par_hex();
    println!("CSG_FIRMANTE_PUB_HEX={publica}");
    println!("CSG_NOTARIO_PUB_HEX={publica}");
    // Solo el hex por stderr: `2>clave.txt` debe dejar un archivo con
    // una sola línea (64 hex), que es lo que lee el cargador de secretos.
    // La instrucción de guardado vive en CONFIGURACION.md, no aquí:
    // una segunda línea en stderr rompía la carga del archivo.
    eprintln!("{privada}");
}
