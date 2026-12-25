use secp256k1::{Secp256k1, VerifyOnly};
use std::sync::LazyLock;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub static VERIFY: LazyLock<Secp256k1<VerifyOnly>> =
    LazyLock::new(Secp256k1::verification_only);

fn main() {
    std::hint::black_box(&VERIFY);
}
