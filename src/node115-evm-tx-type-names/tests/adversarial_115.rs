use node115_evm_tx_type_names::{Node115EvmTransactionType, VARIANTS};

#[test]
fn all_five_tx_types_round_trip_tags_and_tagged_words() {
    let expected = [
        (0u8, 0x0009u16, Node115EvmTransactionType::Legacy, "Legacy"),
        (1, 0x0109, Node115EvmTransactionType::Eip2930, "Eip2930"),
        (2, 0x0209, Node115EvmTransactionType::Eip1559, "Eip1559"),
        (3, 0x0309, Node115EvmTransactionType::Eip4844, "Eip4844"),
        (4, 0x0409, Node115EvmTransactionType::Eip7702, "Eip7702"),
    ];

    assert_eq!(VARIANTS.len(), expected.len());
    for (tag, word, kind, name) in expected {
        assert_eq!(VARIANTS[tag as usize], name);
        assert_eq!(kind.tag(), tag);
        assert_eq!(kind.name(), name);
        assert_eq!(kind.tagged_word(), word);
        assert_eq!(
            Node115EvmTransactionType::from_bytes(name.as_bytes()),
            Some(kind)
        );
    }
}

#[test]
fn rejects_empty_prefixes_suffixes_and_non_utf8() {
    assert_eq!(Node115EvmTransactionType::from_bytes(b""), None);
    assert_eq!(
        Node115EvmTransactionType::from_bytes(&[0xff, 0xfe, 0x00]),
        None
    );

    for name in VARIANTS {
        let bytes = name.as_bytes();
        for len in 0..bytes.len() {
            assert_eq!(Node115EvmTransactionType::from_bytes(&bytes[..len]), None);
        }
        for suffix in [b'\0', b' ', b'\r', b'\n', b'0'] {
            let mut ext = bytes.to_vec();
            ext.push(suffix);
            assert_eq!(Node115EvmTransactionType::from_bytes(&ext), None);
        }
    }
}

#[test]
fn rejects_single_bit_flips_and_uppercase_eip_spellings() {
    for bad in [
        b"EIP2930".as_slice(),
        b"EIP1559",
        b"EIP4844",
        b"EIP7702",
        b"Eip-1559",
        b"Eip2718",
        b"LEGACY",
        b"legacy",
    ] {
        assert_eq!(Node115EvmTransactionType::from_bytes(bad), None);
    }

    for name in VARIANTS {
        let bytes = name.as_bytes();
        for idx in 0..bytes.len() {
            for bit in 0..8 {
                let mut mutated = bytes.to_vec();
                mutated[idx] ^= 1u8 << bit;
                assert_eq!(
                    Node115EvmTransactionType::from_bytes(&mutated),
                    None,
                    "mutated {name} at [{idx}] bit {bit} unexpectedly matched"
                );
            }
        }
    }
}
