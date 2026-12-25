use node115_msgpack_number_identifier::{Caller, Decoded, ResultValue::*, Unexpected};

#[test]
fn marker_and_payload_eof_have_different_origins() {
    assert!(Caller::from_entry(0x1af3b71).is_none());
    for (entry, error_address) in [
        (0x1af3b70, 0x641ccb0),
        (0x328bc70, 0x64622f0),
        (0x48cccb0, 0x6497718),
    ] {
        let caller = Caller::from_entry(entry).unwrap();
        assert_eq!(
            caller.decode_scalar(None, &[]),
            Some(Decoded {
                value: UnexpectedEof { error_address },
                consumed: 0
            })
        );
        for (peek, input) in [(None, &[0xcd, 1][..]), (Some(0xcd), &[1][..])] {
            assert_eq!(
                caller.decode_scalar(peek, input),
                Some(Decoded {
                    value: UnexpectedEof {
                        error_address: 0x64622f0
                    },
                    consumed: input.len()
                })
            );
        }
    }
}

#[test]
fn wire_fixints_and_peeked_payloads() {
    let caller = Caller::from_entry(0x1af3b70).unwrap();
    for (byte, value) in [
        (1, Variant(1)),
        (91, Variant(91)),
        (
            92,
            InvalidValue {
                unsigned: 92,
                variant_count: 92,
            },
        ),
        (0xff, InvalidType(Unexpected::Signed(u64::MAX))),
    ] {
        assert_eq!(
            caller.decode_scalar(None, &[byte, 0]),
            Some(Decoded { value, consumed: 1 })
        );
        assert_eq!(
            caller.decode_scalar(Some(byte), &[]),
            Some(Decoded { value, consumed: 0 })
        );
    }
    assert_eq!(
        caller.decode_scalar(Some(0xcc), &[91, 92]),
        Some(Decoded {
            value: Variant(91),
            consumed: 1
        })
    );
    assert_eq!(caller.decode_scalar(None, &[0xc1]), None);
}
