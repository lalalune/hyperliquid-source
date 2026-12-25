//! Indented JSON of a vote on global settings, outside the tagged action enum.
//!
//! #115 writes such votes from a struct with the keys N and Q (0x28992c0) and from a map (0x25641d0).
//! The other roots keep helpers shared: keyed() has integer keys and a second output type, displayed()
//! the string writer, and keys() a vector of items wider than a byte.
mod bole;
mod vote_action;
use node115_alt_trading_action_serialize::Keyed;
use serde::Serialize;
use std::hint::black_box;
use vote_action::VoteGlobalAction;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
struct Pending {
    #[serde(rename = "N")]
    number: u64,
    #[serde(rename = "Q")]
    action: VoteGlobalAction,
}
fn pretty(a: &Vec<Pending>) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(a)
}
fn map(a: &std::collections::BTreeMap<u64, VoteGlobalAction>) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(a)
}
fn keys(maps: &Keyed) -> Vec<u64> {
    maps.3.keys().map(|key| key.0).collect()
}
fn titled(text: &node115_alt_trading_action_serialize::types::Text, key: u8) -> serde_json::Result<Vec<u8>> {
    let mut out = Vec::new();
    bole::title(text, key, &mut serde_json::Serializer::pretty(&mut out))?;
    Ok(out)
}
struct Displayed<'a>(&'a u64);
impl Serialize for Displayed<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self.0)
    }
}
fn displayed(value: &u64) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(&Displayed(value))
}
fn keyed(maps: &Keyed, file: std::fs::File) -> serde_json::Result<Vec<u8>> {
    serde_json::to_writer_pretty(std::io::BufWriter::new(file), maps)?;
    serde_json::to_vec_pretty(maps)
}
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
    ($c:meta, $t:ty: $($k:literal)*) => { #[cfg($c)] black_box::<&[fn(&mut [u64; 16])]>(&[$(<$t as Weight>::weigh::<$k>),*]); };
}
macro_rules! weights { ($($t:ty),*) => { $(impl Weight for $t {})* }; }
use node115_alt_trading_action_serialize as lib;
weights!(lib::types::Index, lib::vote_global::Mode, lib::unvalidated::UnvalidatedString, lib::outcome::OutcomeDeployOperation, bole::UserId, vote_action::Value, serde_json::Serializer<u8>, serde_json::Error, String, Vec<u8>, Option<u8>, Pending);

fn main() {
    fillers!(wt, lib::types::Index: 0 1 2 3 4 5 6 7);
    fillers!(wt2, lib::types::Index: 8 9 10 11 12 13 14 15 16 17 18 19);
    fillers!(wg, lib::vote_global::Mode: 0 1 2 3 4 5 6 7);
    fillers!(wu, lib::unvalidated::UnvalidatedString: 0 1 2 3 4 5 6 7);
    fillers!(wo, lib::outcome::OutcomeDeployOperation: 0 1 2 3 4 5 6 7);
    fillers!(wb, bole::UserId: 0 1 2 3 4 5 6 7);
    fillers!(wa, vote_action::Value: 0 1 2 3 4 5 6 7);
    fillers!(ws, serde_json::Serializer<u8>: 0 1 2 3 4 5 6 7);
    fillers!(ws2, serde_json::Serializer<u8>: 8 9 10 11 12 13 14 15 16 17 18 19);
    fillers!(we, serde_json::Error: 0 1 2 3 4 5 6 7);
    fillers!(wx, String: 0 1 2 3 4 5 6 7);
    fillers!(wv, Vec<u8>: 0 1 2 3 4 5 6 7);
    fillers!(wn, Option<u8>: 0 1 2 3 4 5 6 7);
    fillers!(wp, Pending: 0 1 2 3 4 5 6 7);
    vote_action::retain::<Pending>();
    type Sink<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>;
    black_box(vote_action::Value::serialize::<Sink> as *const ());
    black_box(bole::Additional::serialize::<Sink> as *const ());
    black_box(bole::write_hex::<Sink> as *const ());
    black_box(titled as fn(&_, _) -> _);
    black_box(keyed as fn(&_, _) -> _);
    black_box(pretty as fn(&_) -> _);
    black_box(map as fn(&_) -> _);
    black_box(displayed as fn(&_) -> _);
    black_box(keys as fn(&_) -> _);
}
