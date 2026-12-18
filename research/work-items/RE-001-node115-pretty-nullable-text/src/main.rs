use serde::{Serialize, Serializer, ser::SerializeStructVariant};
use serde_json::ser::{Compound, PrettyFormatter};
use std::hint::black_box;
type Fields<'a> = Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

// Constructed from a one-byte str. The fixed width follows the observed callers.
mod key {
    pub struct Single(&'static [u8; 1]);
    impl Single {
        pub fn new(key: &'static str) -> Self {
            Self(key.as_bytes().try_into().unwrap())
        }
        pub fn as_str(&self) -> &'static str {
            // SAFETY: new accepts only one-byte UTF-8 strings, and the backing array is immutable.
            unsafe { std::str::from_utf8_unchecked(self.0) }
        }
    }
}
use key::Single;
#[inline(never)]
fn description(fields: &mut Fields, value: &Wrapper) -> serde_json::Result<()> {
    fields.serialize_field("d", value)
}
#[inline(never)]
fn optional(fields: &mut Fields, key: Single, value: &Wrapper) -> serde_json::Result<()> {
    fields.serialize_field(key.as_str(), value)
}
fn main() {
    use serde::ser::SerializeMap;
    black_box(Fields::serialize_key::<str> as *const ());
    black_box(description as *const ());
    black_box(optional as *const ());
    black_box(Single::new("g"));
    black_box(Vec::<u64>::reserve as *const ());
}
struct Wrapper(Option<String>);
impl Serialize for Wrapper {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match &self.0 {
            Some(value) => s.serialize_str(value),
            None => s.serialize_none(),
        }
    }
}
#[test]
fn write_optional() {
    let mut out = Vec::new();
    let mut s = serde_json::Serializer::pretty(&mut out);
    let mut fields = s.serialize_struct_variant("Global", 0, "aaa", 3).unwrap();
    optional(&mut fields, Single::new("g"), &Wrapper(None)).unwrap();
    optional(&mut fields, Single::new("v"), &Wrapper(Some(String::new()))).unwrap();
    description(&mut fields, &Wrapper(Some("\"".into()))).unwrap();
    fields.end().unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        r#"{
  "aaa": {
    "g": null,
    "v": "",
    "d": "\""
  }
}"#
    );
}
#[test]
#[should_panic]
fn reject_non_ascii() {
    let _ = Single::new("é");
}
#[test]
#[should_panic]
fn reject_empty() {
    let _ = Single::new("");
}
