use std::{env, fs, path::Path};

fn main() {
    let manifest = env::var("CARGO_MANIFEST_DIR").unwrap();
    let root = Path::new(&manifest);
    let bundle = root.join("web-dist");
    let workspace = root.join("../../web/dist");
    println!("cargo:rerun-if-env-changed=CASDOG_DEV_PLACEHOLDER");
    let dist = if bundle.exists() { bundle } else { workspace };
    println!("cargo:rerun-if-changed={}", dist.display());
    let dist = if dist.join("index.html").is_file()
        && fs::read_dir(&dist)
            .unwrap()
            .flatten()
            .any(|file| file.path().extension().is_some_and(|e| e == "wasm"))
    {
        dist.canonicalize().unwrap()
    } else if env::var("CASDOG_DEV_PLACEHOLDER").as_deref() == Ok("1")
        && env::var("PROFILE").as_deref() == Ok("debug")
    {
        let fallback = Path::new(&env::var("OUT_DIR").unwrap()).join("placeholder");
        fs::create_dir_all(&fallback).unwrap();
        fs::write(
            fallback.join("index.html"),
            "<!doctype html><title>Casdog</title>Development API only",
        )
        .unwrap();
        fallback
    } else {
        panic!(
            "Missing Casdog UI. Run trunk build --release in web/ first. For API-only debug builds set CASDOG_DEV_PLACEHOLDER=1."
        )
    };
    println!("cargo:rustc-env=CASDOG_WEB_DIST={}", dist.display());
}
