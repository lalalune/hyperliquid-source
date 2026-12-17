fn main() {
    if std::env::var_os("CARGO_FEATURE_UNPREFIXED_MALLOC_ON_SUPPORTED_PLATFORMS").is_none() {
        println!("cargo:rustc-cfg=prefixed");
    }
}
