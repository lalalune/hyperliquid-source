//! Tests link the same optimized rlib as the object comparison.
use consensus_number_fields::{compact_number, direct_number, pretty_number};
use serde::{ser::SerializeMap, Serializer};
use serde_json::Serializer as Json;

#[test]
fn pretty_separators_and_unsigned_range() {
    let mut output = Vec::with_capacity(1);
    let mut json = Json::pretty(&mut output);
    let mut map = json.serialize_map(None).unwrap();
    pretty_number(&mut map, "zero", &0).unwrap();
    pretty_number(&mut map, "two\nlines", &(1_u64 << 63)).unwrap();
    pretty_number(&mut map, "max", &u64::MAX).unwrap();
    map.end().unwrap();
    assert_eq!(
        output,
        br#"{
  "zero": 0,
  "two\nlines": 9223372036854775808,
  "max": 18446744073709551615
}"#
    );
}

#[test]
fn compact_escapes_duplicate_keys_and_growth() {
    let mut output = Vec::new();
    let mut json = Json::new(&mut output);
    let mut map = json.serialize_map(Some(3)).unwrap();
    for n in [0, 99, u64::MAX] {
        compact_number(&mut map, "a\"\\", &n).unwrap();
    }
    map.end().unwrap();
    assert_eq!(
        output,
        br#"{"a\"\\":0,"a\"\\":99,"a\"\\":18446744073709551615}"#
    );
}

#[test]
fn decimal_boundaries_and_direct_entry_control() {
    for power in 0..=19 {
        let n = 10_u64.pow(power);
        for value in [n - 1, n, n + 1] {
            let mut output = Vec::new();
            let mut json = Json::pretty(&mut output);
            let mut map = json.serialize_map(Some(2)).unwrap();
            pretty_number(&mut map, "n", &value).unwrap();
            direct_number(&mut map, "control", &value).unwrap();
            map.end().unwrap();
            assert_eq!(
                output,
                format!("{{\n  \"n\": {value},\n  \"control\": {value}\n}}").as_bytes()
            );
            output.clear();
            let mut json = Json::new(&mut output);
            let mut map = json.serialize_map(Some(1)).unwrap();
            compact_number(&mut map, "n", &value).unwrap();
            map.end().unwrap();
            assert_eq!(output, format!("{{\"n\":{value}}}").as_bytes());
        }
    }
}
