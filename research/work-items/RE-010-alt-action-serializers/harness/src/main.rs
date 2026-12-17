use node115_alt_trading_action_serialize::Action;
use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn compact(a: &Action) -> serde_json::Result<Vec<u8>> {
    node115_alt_trading_action_serialize::to_json(a)
}
fn compact_here(a: &Action) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(a)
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
fn main() {
    black_box(displayed as fn(&_) -> _);
    black_box(compact as fn(&_) -> _);
    black_box(compact_here as fn(&_) -> _);
    black_box(pretty as fn(&_) -> _);
    black_box(named as fn(&_) -> _);
    black_box(owned as fn(&_) -> _);
}
