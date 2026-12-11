use node_runtime::artifact::{IndexedNodeMetadata, NodeMetadata};

#[test]
fn reads_the_checked_in_node_115_envelope() {
    let doc = include_bytes!("../../../artifacts/node/115/node_metadata.json");
    let observed = IndexedNodeMetadata::from_reader(&doc[..]).unwrap();
    assert_eq!(observed.index, 115);
    assert_eq!(observed.metadata.hv, 109);
    assert_eq!(
        observed.metadata.bh,
        [
            0x81, 0xce, 0x5b, 0xc5, 0x73, 0x75, 0xa1, 0xd5, 0xf9, 0x1d, 0x0f, 0xa7, 0x80, 0x90,
            0x23, 0x62, 0x6a, 0xb0, 0x4b, 0x5f, 0xe3, 0x8f, 0x48, 0x91, 0x02, 0x05, 0x4d, 0x4b,
            0x28, 0x0c, 0x5d, 0x6b,
        ]
    );
}

#[test]
fn map_order_and_positional_fields_produce_the_same_result() {
    let hex = "aB".repeat(32);
    let map = serde_json::json!({"bh": hex, "hv": u64::MAX});
    let positional = serde_json::json!([u64::MAX, hex]);
    let expected = NodeMetadata {
        hv: u64::MAX,
        bh: [0xab; 32],
    };
    for input in [map, positional] {
        assert_eq!(
            serde_json::from_value::<NodeMetadata>(input).unwrap(),
            expected
        );
    }
}

#[test]
fn rejects_missing_fields_bad_width_and_the_wrong_variant() {
    for payload in [
        serde_json::json!({"hv": 1}),
        serde_json::json!([1, "0x12"]),
        serde_json::json!([1, "00".repeat(33)]),
        serde_json::json!([-1, "00".repeat(32)]),
        serde_json::json!([1, "é".repeat(32)]),
        serde_json::json!([1, "00".repeat(32), 3]),
    ] {
        assert!(serde_json::from_value::<NodeMetadata>(payload).is_err());
    }
    let doc = br#"{"hvs":{"hyperliquid_index":115,"c":{"VisorMetadata":{"hv":109,"bh":""}}}}"#;
    assert!(IndexedNodeMetadata::from_reader(&doc[..]).is_err());
}

#[test]
fn stops_reading_an_overlong_hash_at_the_envelope_limit() {
    use std::io::{Cursor, Read};

    let prefix = br#"{"hvs":{"hyperliquid_index":115,"c":{"NodeMetadata":{"hv":109,"bh":""#;
    let mut doc = prefix.to_vec();
    doc.resize(64 * 1024 + 128, b'0');
    doc.extend_from_slice(br#""}}}}"#);
    let mut reader = Cursor::new(doc);
    let error = IndexedNodeMetadata::from_reader(reader.by_ref()).unwrap_err();
    assert_eq!(reader.position(), 64 * 1024 + 1);
    assert!(error.to_string().contains("64 KiB"));
}

#[test]
fn accepts_exactly_the_limit_and_rejects_a_byte_beyond_even_after_complete_json() {
    let sample = include_bytes!("../../../artifacts/node/115/node_metadata.json");
    let mut document = sample.to_vec();
    document.resize(64 * 1024, b' ');
    assert_eq!(
        IndexedNodeMetadata::from_reader(&document[..]).unwrap(),
        IndexedNodeMetadata::from_reader(&sample[..]).unwrap()
    );
    document.push(b' ');
    assert!(
        IndexedNodeMetadata::from_reader(&document[..])
            .unwrap_err()
            .to_string()
            .contains("64 KiB")
    );
}
