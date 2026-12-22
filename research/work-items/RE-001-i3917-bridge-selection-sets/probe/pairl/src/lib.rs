// Probe for the BTreeSet<(float, [u8; 20])> collect 0x451f270 of #115 (MIT): the collect lives in a library crate, so ThinLTO imports the insertion sort but not insert_tail. Nothing here is run.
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
