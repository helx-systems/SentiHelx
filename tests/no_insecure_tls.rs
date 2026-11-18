//! #16: no hay forma de desactivar la verificación TLS. El rechazo de un certificado autofirmado real no tiene
//! test (exigiría dev-dependencies); esta guardia asegura que el flag que lo apagaría no entra a `src/`.

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn src_never_disables_tls_verification() {
    // Cubre `..._certs` y `..._hostnames`. La aguja se arma en dos partes para que este archivo no la contenga.
    let needle = concat!("danger_accept_", "invalid");
    let mut files = Vec::new();
    rust_files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(!files.is_empty(), "no se encontró src/");
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(
            !text.contains(needle),
            "{} desactiva la verificación TLS",
            f.display()
        );
    }
}
