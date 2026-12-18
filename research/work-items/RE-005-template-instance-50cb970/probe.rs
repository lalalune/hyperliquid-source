//! Compact JSON variant of the locked RE-010 indented harness.
//! Keep wider vector growth present alongside byte buffers.
use node115_alt_trading_action_serialize::{Action, Keyed};
use serde::Serialize;
use std::{fs::File, hint::black_box, io::BufWriter};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn compact(a: &Action) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(a)
}
struct Displayed<'a>(&'a u64);
impl Serialize for Displayed<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self.0)
    }
}
fn displayed(value: &u64) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&Displayed(value))
}
fn keyed(maps: &Keyed, file: File) -> serde_json::Result<Vec<u8>> {
    serde_json::to_writer(BufWriter::new(file), maps)?;
    serde_json::to_vec(maps)
}
fn keys(maps: &Keyed) -> Vec<u64> {
    maps.3.keys().map(|key| key.0).collect()
}
fn main() {
    black_box(instance as fn(&_, &mut _) -> _);
    black_box(words as fn(&mut _, _));
    black_box(compact as fn(&_) -> _);
    black_box(displayed as fn(&_) -> _);
    black_box(keyed as fn(&_, _) -> _);
    black_box(keys as fn(&_) -> _);
}
fn words(v: &mut Vec<u64>, size: usize) {
    v.reserve(size)
}
use node115_alt_trading_action_serialize::types::L1Map;
use node115_alt_trading_action_serialize::types::Text;
struct Keywords(L1Map<Text, Text>);
impl Serialize for Keywords {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, writer: S) -> Result<S::Ok, S::Error> {
        writer.collect_seq(self.0.iter())
    }
}
struct Instance {
    id: Text,
    keyword_to_value: Keywords,
}
type Target<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::CompactFormatter>;
#[inline(never)]
fn instance(value: &Instance, s: &mut Target<'_>) -> serde_json::Result<()> {
    s.punctuation(b'{');
    s.quoted("id");
    s.punctuation(b':');
    s.quoted(&value.id.0);
    s.punctuation(b',');
    s.quoted("keywordToValue");
    s.punctuation(b':');
    value.keyword_to_value.serialize(&mut *s)?;
    s.punctuation(b'}');
    Ok(())
}
