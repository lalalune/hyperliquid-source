#![forbid(unsafe_code)]
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use serde_json::ser::{Compound, PrettyFormatter};
use std::collections::BTreeMap;

type Json<'a, 'b> = serde_json::Serializer<&'a mut Vec<u8>, PrettyFormatter<'b>>;
type Map<'a, 'b, 'c> = Compound<'a, &'b mut Vec<u8>, PrettyFormatter<'c>>;

// A fallible Serialize instantiation for the call boundary only. The nested
// Exchange schema is deliberately outside the wrapper comparison.
struct Payload(BTreeMap<Vec<u8>, u64>);

impl Serialize for Payload {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

struct State {
    exchange: Box<Payload>,
}

#[inline(never)]
fn snapshot(value: &State, writer: &mut Json) -> serde_json::Result<()> {
    let mut map = writer.serialize_map(Some(1))?;
    key(&mut map, "exchange");
    map.serialize_value(&value.exchange)?;
    map.end()
}

// A str key written into Vec<u8> with PrettyFormatter has no I/O error.
// The object check covers this entire helper including the cold arms.
#[inline(never)]
fn key(map: &mut Map, name: &str) {
    map.serialize_key(name).expect("string key in Vec");
}

// Additional instantiations keep the key length, formatting loop and reserve
// layout dynamic, as in the application's shared helpers.
#[inline(never)]
fn reserve(words: &mut Vec<u64>, count: usize) {
    words.reserve(count)
}

#[inline(never)]
fn dynamic(map: &mut Map, name: &str) {
    key(map, name)
}

#[inline(never)]
fn display(writer: &mut Json, text: &str) -> serde_json::Result<()> {
    writer.collect_str(text)
}

#[inline(never)]
fn aux(map: &mut Map, name: &str) -> serde_json::Result<()> {
    key(map, name);
    map.serialize_value(&())
}

fn main() {
    std::hint::black_box((
        aux as *const (),
        display as *const (),
        reserve as *const (),
        dynamic as *const (),
        snapshot as *const (),
    ));
}
