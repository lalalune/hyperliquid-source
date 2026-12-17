use node115_bridge_event_name_decoder::{Node115BridgeEvent, VARIANTS};

#[test]
fn all_six_variants_round_trip_tags_and_tagged_words() {
    let expected = [
        (0u8, 0x0009u16, Node115BridgeEvent::Deposit, "Deposit"),
        (
            1,
            0x0109,
            Node115BridgeEvent::InvalidatedWithdrawal,
            "InvalidatedWithdrawal",
        ),
        (
            2,
            0x0209,
            Node115BridgeEvent::RequestedWithdrawal,
            "RequestedWithdrawal",
        ),
        (
            3,
            0x0309,
            Node115BridgeEvent::FinalizedWithdrawal,
            "FinalizedWithdrawal",
        ),
        (
            4,
            0x0409,
            Node115BridgeEvent::FinalizedValidatorSetUpdate,
            "FinalizedValidatorSetUpdate",
        ),
        (
            5,
            0x0509,
            Node115BridgeEvent::RequestedValidatorSetUpdateEvent,
            "RequestedValidatorSetUpdateEvent",
        ),
    ];

    assert_eq!(VARIANTS.len(), expected.len());
    for (tag, word, variant, name) in expected {
        assert_eq!(VARIANTS[tag as usize], name);
        assert_eq!(variant.tag(), tag);
        assert_eq!(variant.name(), name);
        assert_eq!(variant.tagged_word(), word);
        assert_eq!(Node115BridgeEvent::from_bytes(name.as_bytes()), Some(variant));
    }
}

#[test]
fn rejects_empty_whitespace_nul_and_truncations() {
    assert_eq!(Node115BridgeEvent::from_bytes(b""), None);
    for name in VARIANTS {
        let bytes = name.as_bytes();
        // Every proper prefix must fail.
        for len in 0..bytes.len() {
            assert_eq!(Node115BridgeEvent::from_bytes(&bytes[..len]), None);
        }
        // Trailing NUL, space, newline, and extra byte must fail.
        for suffix in [b'\0', b' ', b'\n', b'x', 0xff] {
            let mut extended = bytes.to_vec();
            extended.push(suffix);
            assert_eq!(Node115BridgeEvent::from_bytes(&extended), None);
        }
        // Leading whitespace or NUL must fail.
        for prefix in [b'\0', b' ', b'\t'] {
            let mut prefixed = vec![prefix];
            prefixed.extend_from_slice(bytes);
            assert_eq!(Node115BridgeEvent::from_bytes(&prefixed), None);
        }
    }
}

#[test]
fn rejects_case_mutations_and_single_bit_flips() {
    for name in VARIANTS {
        assert_eq!(
            Node115BridgeEvent::from_bytes(name.to_ascii_lowercase().as_bytes()),
            None
        );
        assert_eq!(
            Node115BridgeEvent::from_bytes(name.to_ascii_uppercase().as_bytes()),
            None
        );
        let bytes = name.as_bytes();
        for idx in 0..bytes.len() {
            for bit in 0..8 {
                let mut mutated = bytes.to_vec();
                mutated[idx] ^= 1u8 << bit;
                assert_eq!(
                    Node115BridgeEvent::from_bytes(&mutated),
                    None,
                    "single-bit flip at byte {idx} bit {bit} of {name} must not match"
                );
            }
        }
    }
}

#[test]
fn rejects_near_miss_bridge_event_names_and_non_utf8() {
    let near_misses: &[&[u8]] = &[
        b"Deposits",
        b"RequestedValidatorSetUpdate",
        b"FinalizedValidatorSetUpdateEvent",
        b"Withdrawal",
        b"ValidatorSetUpdate",
        &[0xff, 0xfe, 0x80, 0x00],
    ];
    for input in near_misses {
        assert_eq!(Node115BridgeEvent::from_bytes(input), None);
    }
}
