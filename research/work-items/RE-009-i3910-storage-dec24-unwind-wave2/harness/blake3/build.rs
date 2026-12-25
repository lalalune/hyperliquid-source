//! Sets the cfg flags of the published build script on x86-64 Linux. Its C and assembly files are not compiled.
fn main() {
    for name in ["blake3_sse2_ffi", "blake3_sse41_ffi", "blake3_avx2_ffi", "blake3_avx512_ffi"] {
        println!("cargo:rustc-check-cfg=cfg({name})");
        println!("cargo:rustc-cfg={name}");
    }
}
