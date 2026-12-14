//! Exercise the same comparison crate from which the object sections are read.
use arrays::{compact_bytes, pretty_bytes, pretty_pairs, Item};
use serde::{ser::SerializeMap, Serializer};
use serde_json::Serializer as Json;

#[test]
fn compact_repeated_key_and_all_octets() {
    let mut output = Vec::with_capacity(1);
    let mut json = Json::new(&mut output);
    let mut map = json.serialize_map(None).unwrap();
    let mut fields = Vec::new();
    for n in 0..8 {
        let block = std::array::from_fn(|i| (n * 32 + i) as u8);
        compact_bytes(&mut map, "a\n", &block).unwrap();
        fields.push(format!(
            r#""a\n":[{}]"#,
            block.map(|b| b.to_string()).join(",")
        ));
    }
    map.end().unwrap();
    assert_eq!(output, format!("{{{}}}", fields.join(",")).as_bytes());
}

#[test]
fn pretty_array_indentation_and_sibling() {
    for &b in &[0, 9, 10, 99, 100, 255] {
        let mut output = Vec::new();
        let mut json = Json::pretty(&mut output);
        let mut map = json.serialize_map(Some(2)).unwrap();
        pretty_bytes(&mut map, "bytes", &[b; 32]).unwrap();
        pretty_pairs(&mut map, "end", &vec![]).unwrap();
        map.end().unwrap();
        let items = vec![format!("    {b}"); 32].join(",\n");
        assert_eq!(
            output,
            format!("{{\n  \"bytes\": [\n{items}\n  ],\n  \"end\": []\n}}").as_bytes()
        );
    }
}

#[test]
fn pair_stride_full_width_and_payload_forwarding() {
    let pairs = vec![(0, Item([1; 12])), (u64::MAX, Item([2; 12]))];
    assert_eq!(std::mem::size_of::<(u64, Item)>(), 104);
    let mut output = Vec::new();
    let mut json = Json::pretty(&mut output);
    let mut map = json.serialize_map(None).unwrap();
    pretty_pairs(&mut map, "data", &pairs).unwrap();
    map.end().unwrap();
    let result: std::collections::BTreeMap<String, Vec<(u64, [u64; 12])>> =
        serde_json::from_slice(&output).unwrap();
    assert_eq!(result["data"], [(0, [1; 12]), (u64::MAX, [2; 12])]);
}

#[test]
fn display_field_uses_quoted_value() {
    let mut output = Vec::new();
    let mut json = Json::new(&mut output);
    let mut map = json.serialize_map(Some(1)).unwrap();
    arrays::field_display(&mut map, "k", &arrays::Displayed(u64::MAX)).unwrap();
    map.end().unwrap();
    assert_eq!(output, br#"{"k":"18446744073709551615"}"#);
}
