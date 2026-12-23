fn main() {
    hl_i11389_alloy_hex14::decode::run();
    hl_i11389_alloy_hex14::decode::tails();
    #[cfg(feature = "encode")]
    hl_i11389_alloy_hex14::encode::run();
}
