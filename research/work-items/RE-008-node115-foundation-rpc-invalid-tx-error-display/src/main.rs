use std::hint::black_box;
fn main() {
    black_box(<probe::RpcInvalidTransactionError as std::fmt::Display>::fmt as fn(&probe::RpcInvalidTransactionError, &mut std::fmt::Formatter) -> std::fmt::Result);
}
