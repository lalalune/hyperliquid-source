//! Roots for the four serializers of an action, and filler that sets the weight of codegen units.
//! Nothing here is run.
use actions::{unit::*, vg::*};
use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn compact(a: &Action) -> serde_json::Result<Vec<u8>> { serde_json::to_vec(a) }
fn pretty(a: &Action) -> serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(a) }
fn named(a: &Action) -> Result<Vec<u8>, Error> { rmp_serde::to_vec_named(a) }
fn owned(a: &Action) -> Result<Vec<u8>, Error> {
    let mut s = Serializer::new(Vec::new()).with_struct_map();
    a.serialize(&mut s)?;
    Ok(s.into_inner())
}

/// `Serializer::collect_str` of the two formatters: a second user of the string writer, as in the node.
#[cfg(any(feature = "json", feature = "second"))]
mod text {
    use serde_json::{ser::PrettyFormatter, Result, Serializer};
    use std::fmt::Arguments;
    pub fn pretty(v: &Arguments, s: &mut Serializer<&mut Vec<u8>, PrettyFormatter<'static>>) -> Result<()> { serde::Serializer::collect_str(s, v) }
    pub fn compact(v: &Arguments, s: &mut Serializer<&mut Vec<u8>>) -> Result<()> { serde::Serializer::collect_str(s, v) }

    // The node also writes these without a tag, or outside of a vote.
    #[cfg(feature = "second")]
    pub fn votes(v: &actions::vg::VoteGlobalAction) -> Result<Vec<u8>> { serde_json::to_vec_pretty(v) }
    #[cfg(feature = "second")]
    pub fn validator(v: &actions::vg::ValidatorL1VoteAction) -> Result<Vec<u8>> { serde_json::to_vec_pretty(v) }
    #[cfg(feature = "second")]
    pub fn indices(v: &Vec<actions::unit::Index>, s: &mut Serializer<&mut Vec<u8>, PrettyFormatter<'static>>) -> Result<()> { serde::Serializer::collect_seq(s, v) }
}

/// Second element layout for `RawVecInner::reserve`: the node reserves for more than bytes.
fn words(v: &mut Vec<u32>, n: usize) { v.reserve(n) }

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
/// The module `rmp_serde::encode`.
#[cfg(feature = "second")]
impl Weight for Serializer<Vec<u8>> {}
/// The module `actions::vg`.
#[cfg(feature = "third")]
impl Weight for Title {}
/// The module `rmp::encode`.
impl Weight for rmp::encode::ValueWriteError {}

fn main() {
    #[cfg(any(feature = "json", feature = "second"))]
    black_box((text::pretty as fn(&_, &mut _) -> _, text::compact as fn(&_, &mut _) -> _));
    black_box(words as fn(&mut _, _));
    #[cfg(feature = "second")]
    fillers!(Serializer<Vec<u8>>: 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14);
    #[cfg(feature = "second")]
    black_box((text::votes as fn(&_) -> _, text::validator as fn(&_) -> _, text::indices as fn(&_, &mut _) -> _));
    #[cfg(feature = "third")]
    fillers!(Title: 0 1);
    fillers!(rmp::encode::ValueWriteError: 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29
        30 31 32 33 34 35 36 37 38 39 40 41 42 43 44);
    black_box(compact as fn(&_) -> _);
    black_box(pretty as fn(&_) -> _);
    black_box(named as fn(&_) -> _);
    black_box(owned as fn(&_) -> _);
    black_box(actions::unit::fillers::<u32>());
}
