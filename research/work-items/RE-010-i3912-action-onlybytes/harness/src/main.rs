#[cfg(feature = "separate-unit")]
#[path = "separate.rs"]
mod separate;
use node115_alt_trading_action_serialize::{keyed_to_json, nonces, Action, Keyed};
use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;
use std::{fs::File, hint::black_box, io::BufWriter};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn compact(a: &Action) -> serde_json::Result<Vec<u8>> {
    node115_alt_trading_action_serialize::to_json(a)
}
fn pretty(a: &Action) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(a)
}
fn named(a: &Action) -> Result<Vec<u8>, Error> {
    rmp_serde::to_vec_named(a)
}
fn owned(a: &Action) -> Result<Vec<u8>, Error> {
    let mut s = Serializer::new(Vec::new()).with_struct_map();
    a.serialize(&mut s)?;
    Ok(s.into_inner())
}
/// The node also writes displayed values, which keeps the string writer a shared function.
struct Displayed<'a>(&'a u64);
impl Serialize for Displayed<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self.0)
    }
}
fn displayed(value: &u64) -> serde_json::Result<[Vec<u8>; 2]> {
    let value = Displayed(value);
    Ok([
        serde_json::to_vec(&value)?,
        serde_json::to_vec_pretty(&value)?,
    ])
}
fn keyed(maps: &Keyed, files: [File; 2]) -> serde_json::Result<[Vec<u8>; 2]> {
    let [compact, pretty] = files;
    serde_json::to_writer_pretty(BufWriter::new(pretty), maps)?;
    Ok([
        keyed_to_json(maps, compact)?,
        serde_json::to_vec_pretty(maps)?,
    ])
}
/// rmp-serde 1.3.0 BytesMode::ForceAll tuple: each element is first offered to the OnlyBytes probe
/// serializer, as in the node inner signer writer 0x41d4870 (its two address elements are u64 stand-ins here).
fn forced(a: &Action, x: u64, y: u64) -> Result<Vec<u8>, Error> {
    let mut s = Serializer::new(Vec::new()).with_struct_map().with_bytes(rmp_serde::config::BytesMode::ForceAll);
    (x, y, a).serialize(&mut s)?;
    Ok(s.into_inner())
}
pub fn main() {
    black_box(nonces as fn(&_) -> _);
    black_box(keyed as fn(&_, _) -> _);
    #[cfg(feature = "separate-unit")]
    black_box((separate::held as fn(&_) -> _, separate::BULK));
    black_box(displayed as fn(&_) -> _);
    black_box(compact as fn(&_) -> _);
    black_box(pretty as fn(&_) -> _);
    black_box(named as fn(&_) -> _);
    black_box(owned as fn(&_) -> _);
    black_box(forced as fn(&_, _, _) -> _);
}
