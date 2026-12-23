#[path = "types.rs"]
mod types;
use std::hint::black_box;

fn both<T: types::Both>() {
    let raw = black_box(b"[]".as_slice());
    let _ = black_box(rmp_serde::from_slice::<T>(raw).is_ok());
    let _ = black_box(rmp_serde::from_read::<_, T>(raw).is_ok());
    let _ = black_box(serde_json::from_slice::<T>(raw).is_ok());
    let _ = black_box(serde_json::from_str::<T>("[]").is_ok());
    let _ = black_box(serde_json::from_reader::<_, T>(raw).is_ok());
    let _ = black_box(serde_json::from_value::<T>(black_box(serde_json::Value::Null)).is_ok());
}
include!("cases.rs");

/// Ok type of the three `Result<_, serde_json::Error>` drops at 0x3f1b650, 0x3f219a0 and 0x3f25bd0 (#11364). Their
/// tail call at +0x3b goes to 0x3f3b450, which frees two strings, a vector of strings and an optional string and
/// has no exception table. `VecDeque<String>` gives the same bytes, but its drop keeps a call-site row there.
type Peer = (String, String, Option<String>, Vec<String>, u64, u64);
#[inline(never)]
pub fn peer() {
    both::<Peer>();
}
#[used]
static KEEP: fn() = peer;

#[cfg(test)]
mod tests {
    use super::types::*;
    use serde_json::{json, Value};

    /// Decodes JSON, then checks that both codecs return the same value.
    fn round<T: Both>(v: Value) {
        let x: T = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(serde_json::to_value(&x).unwrap(), v);
        let packed = rmp_serde::to_vec_named(&x).unwrap();
        let y: T = rmp_serde::from_slice(&packed).unwrap();
        assert_eq!(serde_json::to_value(&y).unwrap(), v);
    }

    #[test]
    fn containers_round_trip() {
        round::<Fields<u64>>(json!({
            "one": 1, "many": [1, 2], "ring": [3], "named": {"a": 4}, "numbered": {"5": 6}, "maybe": null,
            "boxed": 7, "pair": [8, 9], "pairs": [[1, 2]], "nested": [[], [3]], "by_name": {"b": 1}, "by_number": {"2": 3},
        }));
        round::<Keyed<String>>(json!({"sorted": ["a", "b"], "hashed": ["c"], "values": {"d": 1}, "lists": {"e": ["f"]}}));
        round::<Strict<Owned<2>>>(json!({"many": ["a"]}));
        assert!(serde_json::from_value::<Strict<u64>>(json!({"many": [], "other": 1})).is_err());
        round::<Flat<u64>>(json!({"count": 1, "x": 2}));
    }

    #[test]
    fn enums_round_trip() {
        for v in [json!("Unit"), json!({"One": 1}), json!({"Two": [1, 2]}), json!({"Named": {"value": 1, "count": 2}}), json!({"Many": [1]})] {
            round::<Variants<Words<3>>>(v);
        }
        round::<Tagged<u64>>(json!({"type": "Named", "value": 1}));
        round::<Tagged<u64>>(json!({"type": "Inner", "Two": [1, 2]}));
        round::<Adjacent<String>>(json!({"t": "Many", "c": ["a"]}));
        round::<Untagged<u64>>(json!([1, 2]));
        round::<Untagged<u64>>(json!(3));
    }
}
