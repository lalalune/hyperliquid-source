//! The crate includes a README copy as its documentation; it has no effect on the code.
fn main() {
    std::fs::write(std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join("README-lib.md"), "").unwrap();
}
