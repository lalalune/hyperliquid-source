use node115_abstraction_kind_decoder::{Node115AbstractionKind, VARIANTS};

#[test]
fn all_seven_variants_round_trip_with_exact_tags_and_words() {
    let all = [
        Node115AbstractionKind::Perp,
        Node115AbstractionKind::Spot,
        Node115AbstractionKind::Token,
        Node115AbstractionKind::Pdi,
        Node115AbstractionKind::ActivateDexAbstraction,
        Node115AbstractionKind::ActivateUnifiedAccount,
        Node115AbstractionKind::AllBoleTokens,
    ];
    assert_eq!(VARIANTS.len(), all.len());
    for (idx, kind) in all.iter().copied().enumerate() {
        assert_eq!(kind.tag(), idx as u8);
        assert_eq!(kind.name(), VARIANTS[idx]);
        assert_eq!(kind.tagged_word(), 0x09 | ((idx as u16) << 8));
        assert_eq!(Node115AbstractionKind::from_bytes(kind.name().as_bytes()), Some(kind));
    }
}

#[test]
fn case_mismatch_whitespace_and_nul_rejected() {
    for bad in [
        &b""[..],
        b"perp",
        b"PERP",
        b"Perp ",
        b"Spot\0",
        b"Token\n",
        b"pdi",
        b"ActivateDexAbstraction ",
        b"ActivateUnifiedAccount2",
        b"AllBoleToken",
    ] {
        assert_eq!(Node115AbstractionKind::from_bytes(bad), None);
    }
}

#[test]
fn malformed_utf8_and_oversized_inputs_rejected() {
    assert_eq!(Node115AbstractionKind::from_bytes(&[0xff, 0xfe, 0xfd]), None);
    assert_eq!(Node115AbstractionKind::from_bytes(b"Perp\xff"), None);
    let big = vec![b'P'; 1024];
    assert_eq!(Node115AbstractionKind::from_bytes(&big), None);
}

#[test]
fn tagged_words_span_0x0009_through_0x0609() {
    let expected = [0x0009u16, 0x0109, 0x0209, 0x0309, 0x0409, 0x0509, 0x0609];
    for (name, exp) in VARIANTS.iter().zip(expected) {
        let kind = Node115AbstractionKind::from_bytes(name.as_bytes()).unwrap();
        assert_eq!(kind.tagged_word(), exp);
    }
}
