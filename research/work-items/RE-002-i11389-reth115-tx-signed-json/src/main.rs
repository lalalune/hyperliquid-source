fn main() {
    #[cfg(feature = "reth115")]
    deps_alloy_serde::reth115::run();
    deps_alloy_serde::decode::run();
    deps_alloy_serde::decode::tails();
    #[cfg(feature = "encode")]
    deps_alloy_serde::encode::run();
}
