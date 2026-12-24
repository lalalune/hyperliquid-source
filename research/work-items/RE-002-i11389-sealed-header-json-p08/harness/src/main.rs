fn main() {
    deps_alloy_serde::decode::run();
    deps_alloy_serde::decode::tails();
    #[cfg(feature = "encode")]
    deps_alloy_serde::encode::run();
    #[cfg(feature = "sealed")]
    deps_alloy_serde::encode::sealed::run();
}
