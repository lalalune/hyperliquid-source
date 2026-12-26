//! Indented JSON next to vectors of wider items, which grow through the same function as the
//! byte buffers. In the main binary that function has byte buffers only.
use node115_alt_trading_action_serialize::{Action, Keyed};
use serde::Serialize;
use std::{fs::File, hint::black_box, io::BufWriter};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn pretty(a: &Action) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(a)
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
fn keyed(maps: &Keyed, file: File) -> serde_json::Result<Vec<u8>> {
    serde_json::to_writer_pretty(BufWriter::new(file), maps)?;
    serde_json::to_vec_pretty(maps)
}
fn keys(maps: &Keyed) -> Vec<u64> {
    maps.3.keys().map(|key| key.0).collect()
}
fn main() {
    black_box(pretty as fn(&_) -> _);
    black_box(displayed as fn(&_) -> _);
    black_box(keyed as fn(&_, _) -> _);
    black_box(keys as fn(&_) -> _);
}
