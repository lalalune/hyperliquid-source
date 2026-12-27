use serde_core::{ser::SerializeMap, Serialize, Serializer};
use std::hint::black_box;
enum Code {
    Parse,
    Busy,
    Invalid,
    Method,
    Oversized,
    Params,
    Internal,
    Other(i32),
}
impl Serialize for Code {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let code = match *self {
            Self::Parse => {
                if cfg!(wrong_value) {
                    -32701
                } else {
                    -32700
                }
            }
            Self::Busy => -32007,
            Self::Invalid => -32600,
            Self::Method => {
                if cfg!(wrong_method) {
                    -32604
                } else {
                    -32601
                }
            }
            Self::Oversized => -32009,
            Self::Params => -32602,
            Self::Internal => -32603,
            Self::Other(x) => x,
        };
        s.serialize_i32(code)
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
    keep::<Code>();
    black_box(itoa::Buffer::format::<i32> as for<'a> fn(&'a mut itoa::Buffer, i32) -> &'a str);
    keep::<i32>();
    keep::<u64>();
    keep::<String>();
    keep::<bool>();
    black_box(reserve::<u16> as fn(_, _));
    black_box(reserve::<u64> as fn(_, _));
    black_box(reserve::<[u64; 4]> as fn(_, _));
}
