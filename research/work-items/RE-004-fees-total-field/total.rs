//! RE-004 #3913. Field adapter probe. Cell controls load timing only.
#![forbid(unsafe_code)]
use serde::{ser::SerializeStruct, Serialize, Serializer};
#[inline(never)]
fn total<S: SerializeStruct>(map: &mut S, value: &std::cell::Cell<i64>) -> Result<(), S::Error> {
    map.serialize_field("total_fees_collected", value)
}
struct Count(i64);
impl Serialize for Count {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_i64(self.0)
    }
}
struct Fees(std::cell::Cell<i64>, Count);
impl Serialize for Fees {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_struct("Fees", 2)?;
        total(&mut map, &self.0)?;
        map.serialize_field("other", &self.1)?;
        map.end()
    }
}
type Writer<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
fn main() {
    std::hint::black_box(total::<<&mut Writer as serde::Serializer>::SerializeStruct> as *const ());
    std::hint::black_box(Vec::<i64>::reserve as *const ());
    let value = std::hint::black_box(Fees(std::cell::Cell::new(1), Count(2)));
    std::hint::black_box(serde_json::to_vec_pretty(&value).unwrap());
}

#[test]
fn signed_boundaries() {
    for value in [i64::MIN, -10000, -1, 0, 1, 9999, 10000, i64::MAX] {
        let bytes =
            serde_json::to_vec_pretty(&Fees(std::cell::Cell::new(value), Count(2))).unwrap();
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            format!("{{\n  \"total_fees_collected\": {value},\n  \"other\": 2\n}}")
        );
    }
}
