use serde::ser::SerializeStructVariant;
use serde_json::ser::{Compound, PrettyFormatter};
use std::hint::black_box;
type Fields<'a> = Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;
macro_rules! fixed {
    ($name:ident,$key:literal,$ty:ty) => {
        #[inline(never)]
        fn $name(fields: &mut Fields, value: $ty) -> serde_json::Result<()> {
            fields.serialize_field($key, &value)
        }
    };
}
fixed!(text, "t", &str);
fixed!(code, "c", &str);
fixed!(time, "t", u64);
#[inline(never)]
fn label(fields: &mut Fields, key: &'static str, value: &str) -> serde_json::Result<()> {
    fields.serialize_field(key, &value)
}
fn main() {
    black_box(format_numbers as *const ());
    black_box(pair as *const ());
    black_box(text as *const ());
    black_box(code as *const ());
    black_box(time as *const ());
    black_box(label as *const ());
    black_box(Vec::<u64>::reserve as *const ());
}
#[inline(never)]
fn amount(fields: &mut Fields, value: u32) {
    let _ = fields.serialize_field("a", &value);
}
#[inline(never)]
fn limit(fields: &mut Fields, value: u64) {
    let _ = fields.serialize_field("m", &value);
}
#[inline(never)]
fn number(fields: &mut Fields, key: &'static str, value: u64) {
    let _ = fields.serialize_field(key, &value);
}
#[inline(never)]
fn flag(fields: &mut Fields, key: &'static str, value: u8) {
    let _ = fields.serialize_field(key, &(value & 1 != 0));
}
#[inline(never)]
fn pair(fields: &mut Fields, x: u64, y: u64, b: u8, c: u8) -> serde_json::Result<()> {
    amount(fields, x as u32);
    limit(fields, y);
    flag(fields, "a", b);
    flag(fields, "i", c);
    number(fields, "r", x);
    number(fields, "s", y);
    Ok(())
}
fn format_numbers(out: &mut Vec<u8>, n: u64, m: u32) {
    let mut buf = itoa::Buffer::new();
    for val in [n, m as u64] {
        out.extend_from_slice(buf.format(val).as_bytes())
    }
    out.extend_from_slice(buf.format(m).as_bytes());
}

#[test]
fn variant_fields() {
    use serde::Serializer;
    let mut output = Vec::new();
    let mut serializer = serde_json::Serializer::pretty(&mut output);
    let mut map = serializer
        .serialize_struct_variant("Dispatch", 0, "X", 10)
        .unwrap();
    time(&mut map, 0).unwrap();
    text(&mut map, "\n").unwrap();
    code(&mut map, "\"").unwrap();
    label(&mut map, "scale", "").unwrap();
    pair(&mut map, u64::MAX, 0, 2, 3).unwrap();
    map.end().unwrap();
    assert_eq!(
        String::from_utf8(output).unwrap(),
        r#"{
  "X": {
    "t": 0,
    "t": "\n",
    "c": "\"",
    "scale": "",
    "a": 4294967295,
    "m": 0,
    "a": false,
    "i": true,
    "r": 18446744073709551615,
    "s": 0
  }
}"#
    );
}
