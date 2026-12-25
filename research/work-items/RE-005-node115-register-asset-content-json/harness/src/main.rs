//! Roots for the serializers of the deploy payloads, and filler that sets the weight of codegen units. Nothing here is run.
#![allow(dead_code)]
use earlier as _;
mod deploy;
mod mode;
mod register;
mod wrap;
use std::hint::black_box;
fn named(a: &deploy::Action) -> Vec<u8> { rmp_serde::to_vec_named(a).unwrap() }
fn plain(a: &deploy::Action) -> Vec<u8> { rmp_serde::to_vec(a).unwrap() }
fn json(a: &deploy::Action) -> Vec<u8> { serde_json::to_vec(a).unwrap() }
fn pretty(a: &deploy::Action) -> Vec<u8> { serde_json::to_vec_pretty(a).unwrap() }
macro_rules! steps {
    ($w:ident 0) => { for i in 0..16 { $w[i] = $w[i].wrapping_mul($w[(i + 7) & 15] | 1).rotate_left(i as u32) ^ $w[(i + 3) & 15]; } };
    ($w:ident 1) => { steps!($w 0); steps!($w 0); steps!($w 0); steps!($w 0); };
    ($w:ident 2) => { steps!($w 1); steps!($w 1); steps!($w 1); steps!($w 1); };
    ($w:ident 3) => { steps!($w 2); steps!($w 2); steps!($w 2); steps!($w 2); };
}
/// Filler. A method belongs to the codegen unit of the module of its type.
trait Weight {
    #[inline(never)]
    fn weigh<const K: u64>(w: &mut [u64; 16]) { w[0] ^= K; steps!(w 3); }
}
macro_rules! fillers {
    ($t:ty: $($k:literal)*) => { black_box::<&[fn(&mut [u64; 16])]>(&[$(<$t as Weight>::weigh::<$k>),*]); };
}

impl Weight for mode::MarginMode {}
impl Weight for deploy::Anchor {}
impl Weight for Vec<deploy::Anchor> {}
fn main() {
    black_box(named as fn(&_) -> _);
    black_box(plain as fn(&_) -> _);
    black_box(json as fn(&_) -> _);
    black_box(pretty as fn(&_) -> _);
    fillers!(mode::MarginMode: 0 1 2 3 4 5 6 7 8 9 10 11 12 13);
    fillers!(Vec<deploy::Anchor>: 0 1 2 3 4 5 6 7 8 9 10 11 12 13);
    fillers!(deploy::Anchor: 0 1 2 3 4 5 6 7 8 9 10 11 12 13);
}
