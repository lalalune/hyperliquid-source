use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Key = [u8; 20];
#[derive(serde::Serialize)]
enum Map {
    Small(VecDeque<(Key, u64)>),
    Large(BTreeMap<Key, u64>),
}
#[derive(serde::Serialize)]
#[repr(C)]
struct Tc {
    map: Map,
    rest: [u64; 4],
}
// The serializer uses source order, the drop observes the layout below.
// Unobserved fields are storage stand-ins, not a wire format.
#[derive(serde::Serialize)]
#[repr(C)]
struct Qc {
    signers: Vec<Key>,
    other: [u64; 9],
}
#[repr(C)]
struct Block {
    qc: Qc,
    tc: Option<Tc>,
    tx_hashes: [u64; 2],
    round: u64,
    hash: [u8; 32],
    time: [u32; 3],
    proposer: Key,
}
const _: () = {
    assert!(size_of::<Block>() == 248);
    assert!(std::mem::offset_of!(Block, tc) == 96);
    assert!(std::mem::offset_of!(Block, proposer) == 228);
};
impl serde::Serialize for Block {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut object = s.serialize_struct("Block", 7)?;
        object.serialize_field("proposer", &self.proposer)?;
        object.serialize_field("round", &self.round)?;
        object.serialize_field("tx_hashes", &self.tx_hashes)?;
        object.serialize_field("time", &self.time)?;
        object.serialize_field("qc", &self.qc)?;
        object.serialize_field("tc", &self.tc)?;
        object.serialize_field("hash", &self.hash)?;
        object.end()
    }
}
#[inline(never)]
fn visit(m: Map, f: fn(Key, u64)) {
    match m {
        Map::Small(q) => q.into_iter().for_each(|(k, v)| f(k, v)),
        Map::Large(t) => t.into_iter().for_each(|(k, v)| f(k, v)),
    }
}
// MIT, RE-008-node115-consensus-liner-abbreviation-bytes/src/main.rs.
#[inline(never)]
pub fn abbreviate(s: String) -> String {
    if s.len() > 20 && s.starts_with("0x") {
        let a = s.floor_char_boundary(6);
        let mut b = s.len() - 4;
        while !s.is_char_boundary(b) {
            b += 1;
        }
        format!("{}..{}", &s[..a], &s[b..])
    } else {
        s
    }
}

use serde_json::{to_value, Value};
#[inline(never)]
fn shorten(v: Value) -> Value {
    match v {
        Value::String(s) => Value::String(abbreviate(s)),
        Value::Array(a) => Value::Array(a.into_iter().map(shorten).collect()),
        Value::Object(o) => Value::Object(
            o.into_iter()
                .map(|(k, v)| (abbreviate(k), shorten(v)))
                .collect(),
        ),
        _ => v,
    }
}
#[inline(never)]
fn summary(b: Block) -> Value {
    #[cfg(control)]
    let value = to_value(b).unwrap_or_default();
    #[cfg(not(control))]
    let value = to_value(b).unwrap_or_else(|_| Value::Null);
    shorten(value)
}
#[no_mangle]
pub fn roots() {
    black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    black_box(visit as *const ());
    black_box(summary as *const ());
    black_box(std::ptr::drop_in_place::<Block> as *const ());
}
