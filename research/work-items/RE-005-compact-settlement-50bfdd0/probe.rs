//! Compact settlement writer in the locked RE-010 indented harness.
use node115_alt_trading_action_serialize::{Action, Keyed};
use serde::Serialize;
use std::{fs::File, hint::black_box, io::BufWriter};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn pretty(a: &Action) -> serde_json::Result<Vec<u8>> {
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
    black_box(append_bytes as fn(&mut _, &_));
    black_box(words as fn(&mut _, _));
    black_box(settlement as fn(&_, &mut _) -> _);
    black_box(named_field::<Text> as fn(&mut _, &'static str, &_) -> _);
    black_box(named_field::<(Text, Text)> as fn(&mut _, &'static str, &_) -> _);
    black_box(pretty as fn(&_) -> _);
    black_box(displayed as fn(&_) -> _);
    black_box(keyed as fn(&_, _) -> _);
    black_box(keys as fn(&_) -> _);
}
use serde::ser::{SerializeStruct, SerializeTuple};
type Compound<'a, 'b> =
    serde_json::ser::Compound<'a, &'b mut Vec<u8>, serde_json::ser::CompactFormatter>;
struct SideNames(
    node115_alt_trading_action_serialize::types::Text,
    node115_alt_trading_action_serialize::types::Text,
);
impl Serialize for SideNames {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, writer: S) -> Result<S::Ok, S::Error> {
        let mut pair = writer.serialize_tuple(2)?;
        pair.serialize_element(&self.0)?;
        pair.serialize_element(&self.1)?;
        pair.end()
    }
}
#[inline(never)]
fn side_names(writer: &mut Compound<'_, '_>, names: &SideNames) -> serde_json::Result<()> {
    writer.serialize_field("sideNames", names)
}
use node115_alt_trading_action_serialize::types::{Index, Text};
struct Settlement {
    outcome: Index,
    settle_fraction: Text,
    details: Text,
    name_and_description: (Text, Text),
    side_names: SideNames,
}

#[inline(never)]
fn settlement<'a>(
    value: &Settlement,
    serializer: &mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::CompactFormatter>,
) -> serde_json::Result<()> {
    let mut fields = begin(serializer)?;
    if let Compound::Map { ser: s, .. } = &mut fields {
        s.quoted("outcome");
        s.punctuation(b':');
        s.number(&value.outcome.0);
    }
    named_field(&mut fields, "settleFraction", &value.settle_fraction)?;
    fields.text_field("details", &value.details.0)?;
    named_field(
        &mut fields,
        "nameAndDescription",
        &value.name_and_description,
    )?;
    side_names(&mut fields, &value.side_names)?;
    fields.close_fields(append_bytes)
}
#[inline(never)]
fn named_field<T: Serialize>(
    c: &mut Compound<'_, '_>,
    key: &'static str,
    value: &T,
) -> serde_json::Result<()> {
    c.serialize_field(key, value)
}
fn words(v: &mut Vec<u64>, size: usize) {
    v.reserve(size)
}
#[inline(never)]
fn append_bytes(dst: &mut Vec<u8>, bytes: &[u8]) {
    dst.extend_from_slice(bytes)
}

use serde_json::ser::State;
#[inline(always)]
fn begin<'a, 'b>(
    s: &'a mut serde_json::Serializer<&'b mut Vec<u8>>,
) -> serde_json::Result<Compound<'a, 'b>> {
    s.punctuation(b'{');
    Ok(Compound::Map {
        ser: s,
        state: State::Rest,
    })
}
