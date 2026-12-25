// The upstream build script only turns README.md into crate docs; docs do not change code.
fn main() {
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("README-lib.md");
    std::fs::write(out, "").unwrap();
}
