// Probe for three BTreeSet collects of #115 (MIT): 0x451f270 (float, address) pairs, 0x451e590 u64, 0x451f060 a mapped address set. The collects live in a library crate, as in #115 (see README). Nothing here is run.
use keys::*;
use fx::Pair;
use std::collections::BTreeSet;
use std::marker::PhantomData;
#[allow(improper_ctypes)]
mod ext { use super::*; unsafe extern "Rust" { pub fn pr_a(w: *mut u64) -> Option<Pair>; } }
pub struct PrA;
impl Source<Pair> for PrA {
    #[inline(never)]
    fn pull(words: *mut u64) -> Option<Pair> { unsafe { ext::pr_a(words) } }
}
#[inline(never)]
pub fn pr_a(state: It<Pair, PrA, 9>) -> BTreeSet<Pair> { state.collect() }
#[inline(never)]
pub fn srt(v: &mut Vec<Pair>) { v.sort() }
pub fn mk() -> It<Pair, PrA, 9> { It([7; 9], PhantomData) }
mod ext2 { unsafe extern "Rust" { pub fn big(w: *mut u64) -> Option<u64>; } }
pub struct Big;
impl Source<u64> for Big {
    #[inline(never)]
    fn pull(words: *mut u64) -> Option<u64> { unsafe { ext2::big(words) } }
}
/// BTreeSet<u64> collect over a 144-byte iterator (#115 0x451e590).
#[inline(never)]
pub fn big_a(state: It<u64, Big, 18>) -> BTreeSet<u64> { state.collect() }
pub fn mk2() -> It<u64, Big, 18> { It([7; 18], PhantomData) }
/// BTreeSet<[u8; 20]> collect over a mapped set iterator (#115 0x451f060). #115 maps through a lookup closure;
/// this stand-in closure only gives the same collect, whose fold stays out of line.
#[inline(never)]
pub fn addr_map(s: &BTreeSet<[u8; 20]>) -> BTreeSet<[u8; 20]> { s.iter().map(|a| *a).collect() }
