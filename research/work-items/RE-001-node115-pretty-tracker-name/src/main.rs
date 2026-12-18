use serde::{Serialize, Serializer, ser::SerializeStructVariant};
use serde_json::ser::{Compound, PrettyFormatter};
use std::hint::black_box;
type Fields<'a> = Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[derive(Clone, Copy)]
#[allow(dead_code)]
enum Tracker {
    D,
    V,
    L,
    A,
}
static TAGS: [&[u8; 1]; 4] = [b"d", b"v", b"l", b"a"];

impl Serialize for Tracker {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        // SAFETY: every element of this immutable table is one ASCII byte.
        let label = || unsafe { std::str::from_utf8_unchecked(TAGS[*self as usize]) };
        s.serialize_deferred_str(label)
    }
}

#[inline(never)]
fn tracker(fields: &mut Fields, m: Tracker) {
    let _ = fields.serialize_field("n", &m);
}
fn main() {
    use serde::ser::SerializeMap;
    black_box(&TAGS);
    black_box(Fields::serialize_key::<str> as *const ());
    black_box(tracker as *const ());
    black_box(Vec::<u64>::reserve as *const ());
}

#[test]
fn tracker_fields() {
    for (tag, text) in [
        (Tracker::D, "d"),
        (Tracker::V, "v"),
        (Tracker::L, "l"),
        (Tracker::A, "a"),
    ] {
        let mut out = Vec::new();
        let mut s = serde_json::Serializer::pretty(&mut out);
        let mut fields = s.serialize_struct_variant("Vote", 0, "XX", 2).unwrap();
        tracker(&mut fields, tag);
        fields.serialize_field("q", &0).unwrap();
        fields.end().unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("{{\n  \"XX\": {{\n    \"n\": \"{text}\",\n    \"q\": 0\n  }}\n}}")
        );
    }
}

#[test]
fn deferred_agrees_with_ordinary_strings() {
    for s in ["", "a", "é", "\n\t\0\\\""] {
        let mut out = Vec::new();
        let mut ser = serde_json::Serializer::pretty(&mut out);
        ser.serialize_deferred_str(|| s).unwrap();
        assert_eq!(out, serde_json::to_vec_pretty(s).unwrap());
    }
}
