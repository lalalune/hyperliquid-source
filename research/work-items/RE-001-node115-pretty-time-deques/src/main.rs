use serde::{Serialize, Serializer, ser::SerializeMap};
use serde_json::ser::{Compound, PrettyFormatter};
use std::{collections::VecDeque, hint::black_box};
type Fields<'a> = Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;
type Pretty<'a> = serde_json::Serializer<&'a mut Vec<u8>, PrettyFormatter<'a>>;
struct Time([u32; 3]);
impl std::fmt::Display for Time {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}:{}:{}", self.0[0], self.0[1], self.0[2])
    }
}
impl Serialize for Time {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&&self)
    }
}
#[derive(Serialize)]
struct OraclePxs {
    pxs2: Vec<[[u64; 4]; 3]>,
}
#[repr(C)]
struct EthEventId {
    b: u64,
    t: u64,
    i: u64,
    h: [u8; 32],
    e: u8,
}
impl Serialize for EthEventId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut row = s.serialize_struct("EthEventId", 5)?;
        row.serialize_field("b", &self.b)?;
        row.serialize_field("t", &self.t)?;
        row.serialize_field("e", &self.e)?;
        row.serialize_field("i", &self.i)?;
        row.serialize_field("h", &self.h)?;
        row.end()
    }
}
fn main() {
    black_box(Fields::serialize_entry::<str, VecDeque<(Time, OraclePxs)>> as *const ());
    black_box(Fields::serialize_entry::<str, VecDeque<(Time, EthEventId)>> as *const ());
    black_box(Fields::serialize_entry::<str, String> as *const ());
    black_box(OraclePxs::serialize::<&mut Pretty> as *const ());
    black_box(EthEventId::serialize::<&mut Pretty> as *const ());
    black_box(Vec::<u64>::reserve as *const ());
}
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[test]
fn pairs() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<(Time, OraclePxs)>(), 40);
    assert_eq!(size_of::<(Time, EthEventId)>(), 80);
    assert_eq!(offset_of!((Time, OraclePxs), 1), 16);
    assert_eq!(offset_of!((Time, EthEventId), 1), 16);
    assert_eq!(offset_of!(EthEventId, e), 56);
    assert_eq!(offset_of!(EthEventId, h), 24);
    let mut queue = VecDeque::with_capacity(2);
    for n in 0..3 {
        if n == 2 {
            queue.pop_front();
        }
        queue.push_back((Time([n, 0, 0]), OraclePxs { pxs2: vec![] }));
    }
    assert_eq!(queue.as_slices().1.len(), 1);
    let data = serde_json::to_string_pretty(&queue).unwrap();
    assert_eq!(
        data,
        "[\n  [\n    \"1:0:0\",\n    {\n      \"pxs2\": []\n    }\n  ],\n  [\n    \"2:0:0\",\n    {\n      \"pxs2\": []\n    }\n  ]\n]"
    );
}
