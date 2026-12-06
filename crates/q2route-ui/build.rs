//! Links the app icon resource (`assets/branding/q2route.res`, built by
//! `scripts/make-icons.py`) into the `q2route` executable.

use std::path::PathBuf;

fn main() {
    let res = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("../../assets/branding/q2route.res");
    println!("cargo:rerun-if-changed={}", res.display());
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        assert!(res.exists(), "missing {}", res.display());
        println!("cargo:rustc-link-arg-bins={}", res.display());
    }
}
