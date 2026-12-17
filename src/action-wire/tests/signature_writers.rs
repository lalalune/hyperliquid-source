//! #115 0x46e1500 and 0x53d7120 agree on these signature field bytes.
use action_wire::user::{ContainerMode, SignedAction};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-005-i3912-signature-rmp-callees/vectors.tsv");

fn decode_hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0);
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn every_recovery_byte_in_array_and_named_signature_fields() {
    let mut seen = [[false; 256]; 2];
    for row in VECTORS.lines().skip(1) {
        let mut cols = row.split('\t');
        let named: usize = cols.next().unwrap().parse().unwrap();
        let signature: [u8; 65] = decode_hex(cols.next().unwrap()).try_into().unwrap();
        let field = decode_hex(cols.next().unwrap());
        assert!(cols.next().is_none());
        let v = usize::from(signature[64]);
        assert!(!seen[named][v]);
        seen[named][v] = true;
        let (mode, prefix, action_key, nonce): (_, &[u8], &[u8], &[u8]) = if named == 1 {
            (
                ContainerMode::Map,
                b"\x83\xa9signature",
                b"\xa6action",
                b"\xa5nonce\x00",
            )
        } else {
            (ContainerMode::Array, b"\x93", b"", b"\x00")
        };
        let record = SignedAction {
            signature,
            action: b"\x81\xa4type\xa4noop",
            is_frontend: false,
            vault_address: None,
            expires_after: None,
            nonce: 0,
        };
        let expected = [prefix, &field, action_key, record.action, nonce].concat();
        assert_eq!(
            record.encode(mode).unwrap(),
            expected,
            "named={named} v={v}"
        );
        assert_eq!(SignedAction::decode(&expected), Some(record));
    }
    assert_eq!(seen, [[true; 256]; 2]);
}
