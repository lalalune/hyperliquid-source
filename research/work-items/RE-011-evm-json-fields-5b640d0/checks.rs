#[test]
fn json_fields() {
    assert_eq!(std::mem::offset_of!(Signature, y_parity), 64);
    assert_eq!(size_of::<SignatureFields>(), 96);
    assert_eq!(std::mem::offset_of!(SignatureFields, v), 16);
    assert_eq!(std::mem::offset_of!(SignatureFields, r), 32);
    for bit in [false, true] {
        let input = Signature {
            r: U256([0; 4]),
            s: U256([u64::MAX; 4]),
            y_parity: bit,
        };
        let mut bytes = vec![];
        serde_json::to_writer(Buf(&mut bytes), &input).unwrap();
        let parity = u64::from(bit);
        let digits = "f".repeat(64);
        let expected = format!(
            r#"{{"r":"0x0","s":"0x{digits}","yParity":"0x{parity}","v":"0x{parity}"}}"#
        );
        assert_eq!(bytes, expected.as_bytes());
        let mut pretty = vec![];
        serde_json::to_writer_pretty(Buf(&mut pretty), &input).unwrap();
        assert_eq!(pretty, serde_json::to_vec_pretty(&input).unwrap());
    }
}

#[test]
fn absent_last_field() {
    let record = SignatureFields {
        r: U256([1; 4]),
        s: U256([2; 4]),
        y_parity: None,
        v: None,
    };
    let json = serde_json::to_string(&record).unwrap();
    assert!(json.ends_with(r#","yParity":null}"#));
}
