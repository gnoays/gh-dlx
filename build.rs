//! Embeds the license list shown by `gh dlx licenses`.
//!
//! The release workflow renders it with `cargo about` for each target, covering gh dlx and the
//! crates built into it, and passes its path in `GH_DLX_LICENSES`. Other builds
//! embed `LICENSE` and a note instead.

use std::path::PathBuf;

const VAR: &str = "GH_DLX_LICENSES";

fn main() {
    println!("cargo:rerun-if-env-changed={VAR}");
    let text = match std::env::var_os(VAR).filter(|p| !p.is_empty()) {
        Some(path) => {
            let path = PathBuf::from(path);
            println!("cargo:rerun-if-changed={}", path.display());
            std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("{VAR}: cannot read {}: {e}", path.display()))
        }
        None => {
            println!("cargo:rerun-if-changed=LICENSE");
            let own = std::fs::read_to_string("LICENSE").unwrap();
            format!("{own}\nThird-party licenses are listed only in release builds of gh dlx.\n")
        }
    };
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("licenses.txt");
    std::fs::write(out, text).unwrap();
}
