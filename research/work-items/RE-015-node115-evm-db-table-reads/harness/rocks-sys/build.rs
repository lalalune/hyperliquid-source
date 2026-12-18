// Bindings only. The header is the one in the repository's vendored librocksdb-sys 0.11.0+8.1.1.
fn main() {
    let dir = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let header = dir.join("../../../../../src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/include/rocksdb/c.h");
    println!("cargo:rerun-if-changed={}", header.display());
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("bindings.rs");
    bindgen::Builder::default().header(header.to_str().unwrap()).derive_debug(false).blocklist_type("max_align_t")
        .ctypes_prefix("libc").size_t_is_usize(true).generate().expect("bindgen").write_to_file(out).expect("write");
}
