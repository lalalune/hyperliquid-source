use serde_core::{ser::SerializeMap, Serialize, Serializer};
use std::hint::black_box;
enum UpdateClass {
    Normal,
    Fallback,
}
impl Serialize for UpdateClass {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Normal => s.serialize_unit_variant(
                "UpdateClass",
                0,
                if cfg!(wrong_length) {
                    "Regular"
                } else {
                    "Normal"
                },
            ),
            Self::Fallback => s.serialize_unit_variant(
                "UpdateClass",
                1,
                if cfg!(wrong_label) {
                    "Failover"
                } else {
                    "Fallback"
                },
            ),
        }
    }
}
type Map = <&'static mut serde_json::Serializer<&'static mut Vec<u8>> as Serializer>::SerializeMap;
fn keep<T: Serialize>() {
    let f: fn(&mut Map, &str, &T) -> serde_json::Result<()> = Map::serialize_entry;
    black_box(f);
}
fn reserve<T>(v: &mut Vec<T>, n: usize) {
    v.reserve(n)
}
fn main() {
    keep::<UpdateClass>();
    keep::<u64>();
    black_box(reserve::<u16> as fn(_, _));
    black_box(reserve::<u64> as fn(_, _));
    black_box(reserve::<[u64; 4]> as fn(_, _));
}
