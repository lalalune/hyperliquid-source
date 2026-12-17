use node115_read_precompile_result::{ReadPrecompileResultKind, VARIANTS};

#[test]
fn all_four_variants_match_tags_and_visitor_words() {
    let expected = [
        (0u8, 0x0009u16, ReadPrecompileResultKind::Ok, "Ok"),
        (1, 0x0109, ReadPrecompileResultKind::OutOfGas, "OutOfGas"),
        (2, 0x0209, ReadPrecompileResultKind::Error, "Error"),
        (
            3,
            0x0309,
            ReadPrecompileResultKind::UnexpectedError,
            "UnexpectedError",
        ),
    ];

    assert_eq!(VARIANTS.len(), expected.len());
    for (tag, word, kind, name) in expected {
        assert_eq!(VARIANTS[tag as usize], name);
        assert_eq!(kind.tag(), tag);
        assert_eq!(kind.name(), name);
        assert_eq!(kind.visitor_word(), word);
        assert_eq!(
            ReadPrecompileResultKind::from_bytes(name.as_bytes()),
            Some(kind)
        );
    }
}

#[test]
fn rejects_empty_prefixes_trailing_bytes_and_invalid_utf8() {
    assert_eq!(ReadPrecompileResultKind::from_bytes(b""), None);
    assert_eq!(
        ReadPrecompileResultKind::from_bytes(&[0x80, 0xfe, 0xff]),
        None
    );

    for name in VARIANTS {
        let bytes = name.as_bytes();
        for len in 0..bytes.len() {
            assert_eq!(ReadPrecompileResultKind::from_bytes(&bytes[..len]), None);
        }
        for suffix in [b'\0', b' ', b'\n', b'!'] {
            let mut ext = bytes.to_vec();
            ext.push(suffix);
            assert_eq!(ReadPrecompileResultKind::from_bytes(&ext), None);
        }
    }
}

#[test]
fn rejects_single_bit_flips_on_every_variant_name() {
    for name in VARIANTS {
        let bytes = name.as_bytes();
        for idx in 0..bytes.len() {
            for bit in 0..8 {
                let mut mutated = bytes.to_vec();
                mutated[idx] ^= 1u8 << bit;
                assert_eq!(
                    ReadPrecompileResultKind::from_bytes(&mutated),
                    None,
                    "single-bit flip on {name}[{idx}] bit {bit} must fail"
                );
            }
        }
    }
}
