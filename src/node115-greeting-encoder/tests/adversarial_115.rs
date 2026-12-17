use node115_greeting_encoder::{Detail, FixedPart, Greeting, Signature, encode};

#[test]
fn encodes_unit_variants_and_kind1_wire_order_18_8_10() {
    assert_eq!(encode(&Greeting::Kind2).unwrap(), vec![2]);
    assert_eq!(encode(&Greeting::Kind3).unwrap(), vec![3]);
    assert_eq!(encode(&Greeting::Kind4).unwrap(), vec![4]);
    assert_eq!(encode(&Greeting::Kind5).unwrap(), vec![5]);

    // Kind1 wire order is discriminant 1 followed by varints at_18, at_8, at_10.
    let g1 = Greeting::Kind1 {
        at_18: 251, // 0xfb, 0xfb, 0x00
        at_8: 1,
        at_10: 2,
    };
    assert_eq!(encode(&g1).unwrap(), vec![1, 251, 251, 0, 1, 2]);
}

#[test]
fn encodes_kind0_signatures_and_fixed_variants_preserving_all_recovery_bytes() {
    let mut sig_hi: Signature = [0x01; 65];
    sig_hi[64] = 0xff;
    let sig_lo: Signature = [0x00; 65];

    let g_sig = Greeting::Kind0 {
        blob: vec![0xaa, 0xbb, 0xcc],
        at_98: 42,
        detail: Box::new(Detail::Signatures {
            first: [0x11; 32],
            left: vec![sig_hi],
            right: vec![sig_lo],
            last: [0x22; 32],
        }),
    };
    let wire = encode(&g_sig).unwrap();
    assert_eq!(&wire[..7], &[0, 3, 0xaa, 0xbb, 0xcc, 42, 0]);
    assert_eq!(&wire[7..39], &[0x11; 32]);
    assert_eq!(&wire[wire.len() - 32..], &[0x22; 32]);
    assert!(wire.contains(&0xff));

    let part = FixedPart {
        at_800: 7,
        at_808: 9,
        bytes: [0x5a; 2048],
    };
    let g_fixed = Greeting::Kind0 {
        blob: Vec::new(),
        at_98: 0,
        detail: Box::new(Detail::Fixed(Box::new([part.clone(), part.clone(), part]))),
    };
    let fixed_wire = encode(&g_fixed).unwrap();
    // 1(kind0) + 1(blob len 0) + 1(at_98=0) + 1(detail=2) + 3*(2048 + 1 + 1)
    assert_eq!(fixed_wire.len(), 4 + 3 * (2048 + 2));
    assert_eq!(&fixed_wire[..4], &[0, 0, 0, 2]);
}
