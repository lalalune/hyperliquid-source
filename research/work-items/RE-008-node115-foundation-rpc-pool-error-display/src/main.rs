use std::hint::black_box;
fn main() {
    black_box(<probe::RpcPoolError as std::fmt::Display>::fmt as fn(&probe::RpcPoolError, &mut std::fmt::Formatter) -> std::fmt::Result);
}
