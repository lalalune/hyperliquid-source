use serde_core::{ser::SerializeMap, Serialize, Serializer};
use std::hint::black_box;
struct Address([u8; 20]);
struct Topic([u8; 32]);
#[repr(C)]
struct Bytes(Vec<u8>, usize);
#[inline(never)]
fn emit_hex<S: Serializer>(s: S, v: &[u8]) -> Result<S::Ok, S::Error> {
    let mut text = String::from("0x");
    for b in v {
        use std::fmt::Write;
        write!(text, "{b:02x}").unwrap();
    }
    s.serialize_str(&text)
}
impl Serialize for Address {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        emit_hex(s, &self.0)
    }
}
impl Serialize for Topic {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        emit_hex(s, &self.0)
    }
}
impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        emit_hex(s, &self.0)
    }
}
#[repr(C)]
struct Data {
    topics: Vec<Topic>,
    data: Bytes,
}
#[repr(C)]
pub struct LogRecord<'a> {
    address: &'a Address,
    fields: &'a Data,
}
#[inline(never)]
fn write_address<M: SerializeMap>(map: &mut M, address: &Address) -> Result<(), M::Error> {
    map.serialize_entry("address", address)
}
type Compound<'a, 'b> =
    serde_json::ser::Compound<'a, &'b mut Vec<u8>, serde_json::ser::CompactFormatter>;
#[inline(never)]
fn write_bytes(rec: &mut Compound<'_, '_>, key: &str, value: &Bytes) {
    rec.serialize_entry(key, value)
        .expect("hex string to byte vector");
}
impl LogRecord<'_> {
    #[inline(never)]
    fn serialize(&self, s: &mut serde_json::Serializer<&mut Vec<u8>>) -> serde_json::Result<()> {
        let mut rec = s.serialize_map(None)?;
        write_address(&mut rec, self.address)?;
        rec.serialize_entry(
            if cfg!(wrong_key) { "events" } else { "topics" },
            &self.fields.topics,
        )?;
        write_bytes(
            &mut rec,
            if cfg!(wrong_length) { "value" } else { "data" },
            &self.fields.data,
        );
        rec.end()
    }
}

fn reserve<T>(v: &mut Vec<T>, n: usize) {
    v.reserve(n)
}
fn main() {
    black_box(write_bytes as *const ());
    black_box(LogRecord::serialize as *const ());
    black_box(reserve::<u16> as fn(_, _));
    black_box(reserve::<u64> as fn(_, _));
    black_box(reserve::<[u64; 4]> as fn(_, _));
}

const _: () = {
    assert!(std::mem::size_of::<Topic>() == 32);
    assert!(std::mem::size_of::<Address>() == 20);
    assert!(std::mem::size_of::<Data>() == 56);
    assert!(std::mem::offset_of!(Data, data) == 24);
    assert!(std::mem::size_of::<LogRecord<'_>>() == 16);
    assert!(std::mem::offset_of!(LogRecord<'_>, fields) == 8);
};
