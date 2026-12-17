//! There is no way to disable TLS verification. Rejecting a real self-signed certificate has no
//! test (it would need dev-dependencies); this guard ensures the flag that would turn it off never enters `src/`.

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
    // Covers `..._certs` and `..._hostnames`. The needle is built in two parts so this file does not contain it.
    let needle = concat!("danger_accept_", "invalid");
    let mut files = Vec::new();
    rust_files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(!files.is_empty(), "src/ not found");
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(
            !text.contains(needle),
            "{} disables TLS verification",
            f.display()
        );
    }
}
