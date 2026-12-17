//! Target-grounded boundary and adversarial tests for node #115's final LZ4
//! literal emitter (RE-012-lz4-literal-encoder-115, VAs 0x477e5c0 / 0x477f750).

use node115_lz4_literal_encoder::{Error, encode};

#[test]
fn empty_and_short_literals_encode_without_extension() {
    let input = b"abcdefghijklmno";
    let mut sink = [0xAAu8; 32];
    let mut used = 0;

    // 0 literals: token 0x00, no extension, no literal bytes
    assert_eq!(encode(input, 5, 5, &mut sink, &mut used), Ok(()));
    assert_eq!(used, 1);
    assert_eq!(sink[0], 0x00);

    // 14 literals (max without extension): token 0xE0
    let mut sink2 = [0xBBu8; 32];
    let mut used2 = 2;
    assert_eq!(encode(input, 0, 14, &mut sink2, &mut used2), Ok(()));
    assert_eq!(used2, 17);
    assert_eq!(&sink2[0..2], &[0xBB, 0xBB]);
    assert_eq!(sink2[2], 0xE0);
    assert_eq!(&sink2[3..17], &input[0..14]);
}

#[test]
fn threshold_fifteen_and_multiples_of_255_emit_explicit_extension_bytes() {
    // Exactly 15 literals -> token 0xF0, extension byte 0x00
    let input15 = vec![0x42u8; 15];
    let mut sink = vec![0u8; 32];
    let mut used = 0;
    assert_eq!(encode(&input15, 0, 15, &mut sink, &mut used), Ok(()));
    assert_eq!(used, 17);
    assert_eq!(&sink[..2], &[0xF0, 0x00]);
    assert_eq!(&sink[2..17], &input15[..]);

    // 15 + 255 = 270 literals -> token 0xF0, extension [255, 0]
    let input270: Vec<u8> = (0..270).map(|i| (i & 0xFF) as u8).collect();
    let mut sink270 = vec![0u8; 300];
    let mut used270 = 0;
    assert_eq!(encode(&input270, 0, 270, &mut sink270, &mut used270), Ok(()));
    assert_eq!(used270, 1 + 2 + 270);
    assert_eq!(&sink270[..3], &[0xF0, 255, 0]);
    assert_eq!(&sink270[3..273], &input270[..]);

    // 15 + 2*255 + 7 = 532 literals -> token 0xF0, extension [255, 255, 7]
    let input532: Vec<u8> = (0..532).map(|i| ((i * 3) & 0xFF) as u8).collect();
    let mut sink532 = vec![0u8; 600];
    let mut used532 = 0;
    assert_eq!(encode(&input532, 0, 532, &mut sink532, &mut used532), Ok(()));
    assert_eq!(used532, 1 + 3 + 532);
    assert_eq!(&sink532[..4], &[0xF0, 255, 255, 7]);
    assert_eq!(&sink532[4..536], &input532[..]);
}

#[test]
fn anchor_and_end_slice_bounds_ignore_trailing_input_bytes() {
    let input = b"XXXXhello_worldYYYY";
    let mut sink = [0u8; 16];
    let mut used = 0;
    assert_eq!(encode(input, 4, 15, &mut sink, &mut used), Ok(()));
    assert_eq!(used, 12);
    assert_eq!(sink[0], 11 << 4);
    assert_eq!(&sink[1..12], b"hello_world");
}

#[test]
fn domain_and_anchor_errors_leave_sink_and_used_untouched() {
    let input = b"0123456789";
    let mut sink = [0xCCu8; 8];

    // used > sink.len()
    let mut used = 9;
    assert_eq!(encode(input, 0, 4, &mut sink, &mut used), Err(Error::Domain));
    assert_eq!(used, 9);
    assert_eq!(sink, [0xCC; 8]);

    // end > input.len()
    let mut used = 0;
    assert_eq!(encode(input, 0, 11, &mut sink, &mut used), Err(Error::Domain));
    assert_eq!(used, 0);
    assert_eq!(sink, [0xCC; 8]);

    // Domain precedes Anchor when both fail
    let mut used = 9;
    assert_eq!(encode(input, 8, 2, &mut sink, &mut used), Err(Error::Domain));
    assert_eq!(used, 9);

    // anchor > end -> Anchor error before token write
    let mut used = 0;
    assert_eq!(encode(input, 6, 5, &mut sink, &mut used), Err(Error::Anchor));
    assert_eq!(used, 0);
    assert_eq!(sink, [0xCC; 8]);
}

#[test]
fn failure_boundaries_retain_earlier_stores_without_rollback() {
    // Token boundary: sink full at start
    let input = vec![0x55u8; 270];
    let mut sink = [0xDDu8; 2];
    let mut used = 2;
    assert_eq!(encode(&input, 0, 1, &mut sink, &mut used), Err(Error::Token));
    assert_eq!(used, 2);
    assert_eq!(sink, [0xDD; 2]);

    // Extension boundary on grouped 255 byte: token is retained
    let mut sink_ext1 = [0xDDu8; 1];
    let mut used = 0;
    assert_eq!(encode(&input, 0, 270, &mut sink_ext1, &mut used), Err(Error::Extension));
    assert_eq!(used, 1);
    assert_eq!(sink_ext1, [0xF0]);

    // Extension boundary on final remainder byte: token + 255 retained
    let mut sink_ext2 = [0xDDu8; 2];
    let mut used = 0;
    assert_eq!(encode(&input, 0, 270, &mut sink_ext2, &mut used), Err(Error::Extension));
    assert_eq!(used, 2);
    assert_eq!(sink_ext2, [0xF0, 255]);

    // Literals boundary: whole-copy check rejects before copying any literal,
    // retaining token + extension bytes
    let mut sink_lit = [0xEEu8; 10];
    let mut used = 0;
    assert_eq!(encode(&input, 0, 270, &mut sink_lit, &mut used), Err(Error::Literals));
    assert_eq!(used, 3);
    assert_eq!(&sink_lit[..3], &[0xF0, 255, 0]);
    assert_eq!(&sink_lit[3..], &[0xEE; 7]);
}
