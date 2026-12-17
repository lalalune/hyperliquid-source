#![forbid(unsafe_code)]
// Calls the modular operations of unmodified ruint on 256-bit values.
use ruint::Uint;
use std::hint::black_box as bb;
type U = Uint<256, 4>;
#[inline(never)]
fn am(a: U, b: U, m: U) -> U { a.add_mod(b, m) }
#[inline(never)]
fn mm(a: U, b: U, m: U) -> U { a.mul_mod(b, m) }
#[inline(never)]
fn pm(a: U, b: U, m: U) -> U { a.pow_mod(b, m) }
#[inline(never)]
fn dr(a: U, b: U) -> (U, U) { a.div_rem(b) }
#[inline(never)]
fn rm(a: Uint<512, 8>, b: Uint<512, 8>) -> Uint<512, 8> { a.reduce_mod(b) }
fn main() {
    let a = U::from(std::env::args().count());
    bb(am(bb(a), bb(a), bb(a)));
    bb(mm(bb(a), bb(a), bb(a)));
    bb(pm(bb(a), bb(a), bb(a)));
    bb(dr(bb(a), bb(a)));
    bb(rm(bb(Uint::from(3u64)), bb(Uint::from(7u64))));
    bb(bb(a).to_string());
    bb("12".parse::<U>().ok());
}
