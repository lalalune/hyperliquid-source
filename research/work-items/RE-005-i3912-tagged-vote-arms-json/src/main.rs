//! Root for the serializer and filler that sets the weight of a codegen unit. Nothing here is run.
#![forbid(unsafe_code)]
#![allow(dead_code)]
mod held;
mod vote;
use node115_alt_trading_action_serialize::{keyed_to_json, Action as Others, Keyed};
use serde::{Serialize, Serializer};
use std::{collections::BTreeSet, fmt::Arguments, fs::File, hint::black_box, io::BufWriter};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize)]
#[serde(tag = "type")]
enum Action {
    #[serde(rename = "VoteGlobalAction")]
    VoteGlobal(vote::VoteGlobalAction),
}
/// Other sets of assets, which keep their sequence writer a shared function, as in the node.
#[derive(Serialize)]
struct Sets { a: BTreeSet<u32>, b: BTreeSet<u32> }
/// A second user of the string writer, as in the node.
struct Displayed<'a>(Arguments<'a>);
impl Serialize for Displayed<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&self.0) }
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
impl Weight for held::Heading {}

type Rmp = Result<Vec<u8>, rmp_serde::encode::Error>;
fn named<T: Serialize>(a: &T) -> Rmp { rmp_serde::to_vec_named(a) }
fn owned<T: Serialize>(a: &T) -> Rmp {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    a.serialize(&mut s)?;
    Ok(s.into_inner())
}
/// Indented JSON to a file, a second writer type.
fn keyed(maps: &Keyed, files: [File; 2]) -> serde_json::Result<[Vec<u8>; 2]> {
    let [compact, pretty] = files;
    serde_json::to_writer_pretty(BufWriter::new(pretty), maps)?;
    Ok([keyed_to_json(maps, compact)?, serde_json::to_vec_pretty(maps)?])
}

fn main() {
    black_box(serde_json::to_vec_pretty::<Action> as *const ());
    black_box(named::<Action> as *const ());
    black_box(owned::<Action> as *const ());
    // The other actions and writers of the node, which share the writers of maps and strings with the vote.
    black_box(serde_json::to_vec_pretty::<Others> as *const ());
    black_box(named::<Others> as *const ());
    black_box(keyed as fn(&_, _) -> _);
    black_box(serde_json::to_vec_pretty::<Sets> as *const ());
    black_box(serde_json::to_vec_pretty::<Displayed> as *const ());
    black_box(words as fn(&mut _, _));
    fillers!(held::Heading: 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
}
