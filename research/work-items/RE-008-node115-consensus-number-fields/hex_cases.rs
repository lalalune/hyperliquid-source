//! Link the exact rlib whose codegen units supply the comparisons.
use hex_fields::{field20, optional32, Bytes20, Bytes32};
use serde::{ser::SerializeMap, Serializer};
use serde_json::Serializer as Json;

#[test]
fn zeroes_and_null_are_distinct() {
    let mut output = Vec::new();
    let mut json = Json::new(&mut output);
    let mut map = json.serialize_map(Some(3)).unwrap();
    field20(&mut map, "a", &Bytes20([0; 20])).unwrap();
    optional32(&mut map, "b", &None).unwrap();
    optional32(&mut map, "c", &Some(Bytes32([0; 32]))).unwrap();
    map.end().unwrap();
    assert_eq!(output, br#"{"a":"0x0000000000000000000000000000000000000000","b":null,"c":"0x0000000000000000000000000000000000000000000000000000000000000000"}"#);
}

#[test]
fn all_octets_in_wire_order() {
    for n in 0..=u8::MAX {
        let head = std::array::from_fn(|i| n.wrapping_add(i as u8));
        let tail = std::array::from_fn(|i| n.wrapping_sub(i as u8));
        let mut output = Vec::with_capacity(2);
        let mut json = Json::new(&mut output);
        let mut map = json.serialize_map(None).unwrap();
        field20(&mut map, "k", &Bytes20(head)).unwrap();
        optional32(&mut map, "k", &Some(Bytes32(tail))).unwrap();
        map.end().unwrap();
        let hex = |buf: &[u8]| buf.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            output,
            format!(r#"{{"k":"0x{}","k":"0x{}"}}"#, hex(&head), hex(&tail)).as_bytes()
        );
    }
}

#[test]
fn empty_slice_emits_only_prefix() {
    let mut output = Vec::new();
    impl_serde::serialize::serialize_raw(&mut [], &[], &mut Json::new(&mut output)).unwrap();
    assert_eq!(output, br#""0x""#);
}
