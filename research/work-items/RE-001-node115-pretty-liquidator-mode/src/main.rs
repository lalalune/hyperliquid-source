use serde::{Serialize, ser::SerializeStructVariant};
use serde_json::ser::{Compound, PrettyFormatter};
use std::hint::black_box;
type Fields<'a> = Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;
type Pretty<'a> = serde_json::Serializer<&'a mut Vec<u8>, PrettyFormatter<'a>>;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

mod payload {
    use super::*;
    #[allow(non_camel_case_types, dead_code)]
    pub enum Mode {
        e,
        x,
        d,
    }
    impl Serialize for Mode {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            match self {
                Self::e => s.serialize_unit_variant("Mode", 0, "e"),
                Self::x => s.serialize_unit_variant("Mode", 1, "x"),
                Self::d => s.serialize_unit_variant("Mode", 2, "d"),
            }
        }
    }
    #[derive(Serialize)]
    pub struct Rates {
        min_rate: String,
        max_rate: String,
        kink_rate: String,
        kink_utilization: String,
    }
}
use payload::*;
#[inline(never)]
fn mode<T: Serialize>(fields: &mut Fields, value: &Option<T>) -> serde_json::Result<()> {
    fields.serialize_field("m", value)
}
#[inline(never)]
fn rates<T: Serialize>(fields: &mut Fields, value: &Option<T>) -> serde_json::Result<()> {
    fields.serialize_field("y", value)
}
#[inline(never)]
fn description<T: Serialize>(fields: &mut Fields, value: &Option<T>) -> serde_json::Result<()> {
    fields.serialize_field("d", value)
}
#[inline(never)]
fn optional<T: Serialize>(
    fields: &mut Fields,
    key: &'static str,
    value: &Option<T>,
) -> serde_json::Result<()> {
    fields.serialize_field(key, value)
}
fn pair(fields: &mut Fields, x: &Option<Text>, y: &Option<Text>) -> serde_json::Result<()> {
    optional(fields, "g", x)?;
    optional(fields, "v", y)
}
#[derive(Serialize)]
struct Text(String);
fn main() {
    use serde::ser::SerializeMap;
    black_box(Fields::serialize_entry::<str, String> as *const ());
    black_box(Fields::serialize_entry::<str, u64> as *const ());
    black_box(mode::<Mode> as *const ());
    black_box(rates::<Rates> as *const ());
    black_box(description::<Text> as *const ());
    black_box(pair as *const ());
    black_box(Mode::serialize::<&mut Pretty> as *const ());
    black_box(Rates::serialize::<&mut Pretty> as *const ());
    black_box(Vec::<u64>::reserve as *const ());
}

#[test]
fn variants() {
    for (value, label) in [
        (None, "null"),
        (Some(Mode::e), "\"e\""),
        (Some(Mode::x), "\"x\""),
        (Some(Mode::d), "\"d\""),
    ] {
        let mut out = Vec::new();
        let mut s = serde_json::Serializer::pretty(&mut out);
        let mut fields =
            serde::Serializer::serialize_struct_variant(&mut s, "Global", 0, "HH", 1).unwrap();
        mode(&mut fields, &value).unwrap();
        fields.end().unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("{{\n  \"HH\": {{\n    \"m\": {label}\n  }}\n}}")
        );
    }
}
