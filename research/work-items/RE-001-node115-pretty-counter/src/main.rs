use serde::{Serialize, Serializer, ser::SerializeStructVariant};
use serde_json::ser::number;
use std::hint::black_box;
pub enum Counter {
    B,
    C { i: u64, a: u64 },
}
impl Counter {
    fn emit(&self, s: &mut Pretty) -> serde_json::Result<()> {
        match self {
            Self::B => s.serialize_unit_variant("Counter", 0, "b"),
            Self::C { i, a } => {
                let mut fields = s.serialize_struct_variant("Counter", 1, "c", 2)?;
                number(&mut fields, "i", *i)?;
                number(&mut fields, "a", *a)?;
                fields.end()
            }
        }
    }
}
// Exercise the generic formatter with variable key lengths and field counts.
#[allow(dead_code)]
#[derive(Serialize)]
enum Other {
    OtherName { other: u64, big: String },
    Empty {},
    Example,
}
type Pretty<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
fn main() {
    black_box(Vec::<u64>::reserve as *const ());
    black_box(Other::serialize::<&mut Pretty> as *const ());
    black_box(Counter::emit as *const ());
}
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counter() {
        for (value, expected) in [
            (Counter::B, r#""b""#),
            (
                Counter::C { i: 0, a: u64::MAX },
                "{\n  \"c\": {\n    \"i\": 0,\n    \"a\": 18446744073709551615\n  }\n}",
            ),
            (
                Counter::C { i: 10000, a: 9999 },
                "{\n  \"c\": {\n    \"i\": 10000,\n    \"a\": 9999\n  }\n}",
            ),
        ] {
            let mut out = Vec::new();
            value.emit(&mut Pretty::pretty(&mut out)).unwrap();
            assert_eq!(out, expected.as_bytes());
        }
    }
}
