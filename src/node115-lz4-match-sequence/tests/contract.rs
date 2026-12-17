//! Target-grounded boundary and adversarial tests for node #115's LZ4 match
//! sequence emitter (RE-012-lz4-match-sequence-115).

use node115_lz4_match_sequence::{Error, emit};

#[test]
fn emits_short_sequence_with_le16_offset_and_no_extensions() {
    let mut sink = [0xAAu8; 16];
    let mut used = 1;
    // 3 literals, additional_match 5, distance 0x1234
    assert_eq!(emit(b"xyz", 5, 0x1234, &mut sink, &mut used), Ok(()));
    assert_eq!(used, 1 + 1 + 3 + 2);
    assert_eq!(sink[0], 0xAA);
    assert_eq!(sink[1], (3 << 4) | 5);
    assert_eq!(&sink[2..5], b"xyz");
    assert_eq!(&sink[5..7], &[0x34, 0x12]);
}

#[test]
fn emits_literal_and_match_extensions_at_15_and_255_boundaries() {
    // 15 literals -> [0xFF, 0x00, 15 lits, le16(0), 0x00] when additional_match == 15
    let lits15 = [0x61u8; 15];
    let mut sink = vec![0u8; 64];
    let mut used = 0;
    assert_eq!(emit(&lits15, 15, 0, &mut sink, &mut used), Ok(()));
    assert_eq!(used, 1 + 1 + 15 + 2 + 1);
    assert_eq!(sink[0], 0xFF);
    assert_eq!(sink[1], 0x00);
    assert_eq!(&sink[2..17], &lits15);
    assert_eq!(&sink[17..19], &[0x00, 0x00]);
    assert_eq!(sink[19], 0x00);

    // 270 literals (15 + 255) and additional_match = 526 (15 + 2*255 + 1)
    let lits270 = vec![0x33u8; 270];
    let mut sink2 = vec![0u8; 300];
    let mut used2 = 0;
    assert_eq!(emit(&lits270, 526, 0xFFFF, &mut sink2, &mut used2), Ok(()));
    assert_eq!(used2, 1 + 2 + 270 + 2 + 3);
    assert_eq!(&sink2[0..3], &[0xFF, 255, 0]);
    assert_eq!(&sink2[3..273], &lits270[..]);
    assert_eq!(&sink2[273..275], &[0xFF, 0xFF]);
    assert_eq!(&sink2[275..278], &[255, 255, 1]);
}

#[test]
fn domain_and_each_stage_failure_preserve_partial_prefix_commits() {
    // Domain: used > sink.len() leaves sink untouched
    let mut sink = [0xCCu8; 4];
    let mut used = 5;
    assert_eq!(emit(b"a", 0, 1, &mut sink, &mut used), Err(Error::Domain));
    assert_eq!(used, 5);
    assert_eq!(sink, [0xCC; 4]);

    // Token failure
    let mut sink0 = [0xCCu8; 0];
    let mut used = 0;
    assert_eq!(emit(b"a", 0, 1, &mut sink0, &mut used), Err(Error::Token));
    assert_eq!(used, 0);

    // LiteralExtension failure retains token byte
    let lits270 = vec![0x11u8; 270];
    let mut sink_le = [0xDDu8; 2];
    let mut used = 0;
    assert_eq!(emit(&lits270, 0, 1, &mut sink_le, &mut used), Err(Error::LiteralExtension));
    assert_eq!(used, 2);
    assert_eq!(sink_le, [0xF0, 255]);

    // Literals atomic check failure retains token + literal extension, copies 0 literals
    let mut sink_lit = [0xEEu8; 10];
    let mut used = 0;
    assert_eq!(emit(&lits270, 0, 1, &mut sink_lit, &mut used), Err(Error::Literals));
    assert_eq!(used, 3);
    assert_eq!(&sink_lit[..3], &[0xF0, 255, 0]);
    assert_eq!(&sink_lit[3..], &[0xEE; 7]);

    // Offset atomic 2-byte check failure retains literals, writes 0 offset bytes
    let mut sink_off = [0xBBu8; 5]; // 1 token + 3 literals + 1 byte left (< 2)
    let mut used = 0;
    assert_eq!(emit(b"abc", 15, 0x1234, &mut sink_off, &mut used), Err(Error::Offset));
    assert_eq!(used, 4);
    assert_eq!(&sink_off[..4], &[0x3F, b'a', b'b', b'c']);
    assert_eq!(sink_off[4], 0xBB);

    // MatchExtension failure retains token + literals + offset + earlier 255 bytes
    let mut sink_me = [0x99u8; 7]; // 1 token + 3 literals + 2 offset + 1 ext byte (need 2 for 270)
    let mut used = 0;
    assert_eq!(emit(b"abc", 270, 0x0042, &mut sink_me, &mut used), Err(Error::MatchExtension));
    assert_eq!(used, 7);
    assert_eq!(&sink_me[..], &[0x3F, b'a', b'b', b'c', 0x42, 0x00, 255]);
}
