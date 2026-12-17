use std::process::Command;

fn main() {
    let out = std::env::var("OUT_DIR").unwrap();
    let so = format!("{}/libfakejem.so", out);
    let ok = Command::new("cc").args(["-shared", "-fPIC", "-O2", "-o", &so, "fakejem.c"]).status().unwrap();
    assert!(ok.success());
    println!("cargo:rerun-if-changed=fakejem.c");
    println!("cargo:rustc-link-search=native={}", out);
    println!("cargo:rustc-link-lib=dylib=fakejem");
    println!("cargo:rustc-link-arg=-Wl,--emit-relocs");
}
