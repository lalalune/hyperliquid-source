use std::hint::black_box;
fn main() {
    black_box(<probe::EthApiError as std::fmt::Display>::fmt as fn(&probe::EthApiError, &mut std::fmt::Formatter) -> std::fmt::Result);
}
