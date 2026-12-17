#![forbid(unsafe_code)]
use std::hint::black_box;
use token_pair_115::TokenSpec;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn encode<T:serde::Serialize>(pair: &T) -> [u8;32] {
    use tiny_keccak::{Hasher,Keccak};
    let preimage = rmp_serde::to_vec_named(pair).unwrap();
    let mut state = Keccak::v256();
    state.update(&preimage);
    let mut out = [0;32];
    state.finalize(&mut out);
    out
}
fn main() {
    let spec = black_box(TokenSpec { name: String::from("TOKEN"), sz_decimals: 6, wei_decimals: 8 });
    let pair: fn(&_) -> _ = encode::<(&TokenSpec,u64)>;
    black_box(black_box(pair)(&(&spec,black_box(128))));
    let event: fn(&_) -> _ = encode::<(u64,u64,u64)>;
    black_box(black_box(event)(&black_box((1,2,3))));
}
