#![forbid(unsafe_code)]
use std::hint::black_box as keep;
use ruint::Uint;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn exercise<const N:usize,const L:usize>(a:Uint<N,L>, b:Uint<N,L>) {
    keep(format!("{a:?} {a:x} {a:b} {a:o} {a} {a:X}"));
    let _=keep(keep("1000").parse::<Uint<N,L>>());
    let _=keep(serde_json::to_string(&a));
    let _=keep(serde_json::from_str::<Uint<N,L>>(keep("23")));
    let _=keep(rmp_serde::to_vec(&a));
    keep(a.div_rem(b));
    keep(a.overflowing_mul(b));
    keep(a.to_be_bytes_vec());
    keep(a.bit(keep(3)));
}
fn main() {
    let limbs = keep(Uint::<256,4>::from(123u64));
    keep(limbs.mul_mod(keep(limbs),keep(limbs)));
    let _=keep(Uint::<256,4>::try_from_be_slice(keep(&[2u8;19][..])));
    keep(keep(Uint::<160,3>::from(123)).leading_zeros());
    keep(keep(Uint::<8,1>::from(1)).leading_zeros());
    keep(keep(Uint::<32,1>::from(1)).leading_zeros());
    keep(keep(Uint::<96,2>::from(1)).leading_zeros());
    let a = keep(&[1u64;5][..]);
    let b = keep(&[2u64;5][..]);
    keep(ruint::algorithms::cmp(a,b));
    keep(ruint::algorithms::addmul(keep(&mut [3u64;4][..]),a,b));
    exercise::<64,1>(keep(Uint::from(42u64)),keep(Uint::from(9u64)));
    exercise::<128,2>(keep(Uint::from(42u64)),keep(Uint::from(9u64)));
    exercise::<256,4>(keep(Uint::from(42u64)),keep(Uint::from(9u64)));
    exercise::<512,8>(keep(Uint::from(42u64)),keep(Uint::from(9u64)));
}
