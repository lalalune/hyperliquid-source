//! Adversarial, boundary, streaming, and DoS-guard tests for `bincode-fork`
//! bound to Linux x86-64 node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use bincode_fork::enc::encode_to_vec_sized;
use bincode_fork::{
    ByteVec, Decode, DecodeError, DecoderImpl, EncodeError, EncoderImpl, IntegerType, IoReader,
    SizeWriter, SliceReader, SliceWriter, decode_from_slice, encode_size, encode_to_vec, legacy,
    standard,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::sync::Arc;

#[test]
fn encode_to_vec_sized_matches_encode_to_vec_across_all_configs_and_arc() {
    let payload = Arc::new((
        (
            vec![0u64, 250, 251, 65_535, 65_536, u32::MAX as u64, u64::MAX],
            vec![-1i64, i64::MIN, i64::MAX, 0],
        ),
        (
            "hl-node-115-serialization".to_string(),
            ByteVec(vec![0, 1, 2, 250, 251, 252, 253, 254, 255]),
        ),
    ));

    for base in [standard(), legacy()] {
        for cfg in [base, base.with_big_endian()] {
            for final_cfg in [cfg, cfg.with_limit_bytes(1024)] {
                let a = encode_to_vec(&payload, final_cfg).expect("encode_to_vec");
                let b = encode_to_vec_sized(&payload, final_cfg).expect("encode_to_vec_sized");
                assert_eq!(a, b);
                assert_eq!(encode_size(&payload, final_cfg).unwrap(), a.len() as u64);

                let (dec, consumed): (((Vec<u64>, Vec<i64>), (String, ByteVec)), usize) =
                    decode_from_slice(&a, final_cfg).expect("decode");
                assert_eq!(dec, *payload);
                assert_eq!(consumed, a.len());
            }
        }
    }
}

#[test]
fn btreemap_and_btreeset_enforce_container_limit_and_mul_overflow_dos_guards() {
    // BTreeSet<u64>: 3 elements => usize len (8) + 3 * 8 = 32 bytes.
    let set: BTreeSet<u64> = [10, 20, 30].into_iter().collect();
    let wire = encode_to_vec(&set, standard()).unwrap();
    let (dec, used) =
        decode_from_slice::<BTreeSet<u64>>(&wire, standard().with_limit_bytes(32)).unwrap();
    assert_eq!(dec, set);
    assert_eq!(used, wire.len());
    assert_eq!(
        decode_from_slice::<BTreeSet<u64>>(&wire, standard().with_limit_bytes(31)),
        Err(DecodeError::LimitExceeded)
    );

    // BTreeMap<u64, u64>: 2 entries => usize len (8) + 2 * 16 = 40 bytes.
    let map: BTreeMap<u64, u64> = [(1, 100), (2, 200)].into_iter().collect();
    let mwire = encode_to_vec(&map, standard()).unwrap();
    let (mdec, mused) =
        decode_from_slice::<BTreeMap<u64, u64>>(&mwire, standard().with_limit_bytes(40)).unwrap();
    assert_eq!(mdec, map);
    assert_eq!(mused, mwire.len());
    assert_eq!(
        decode_from_slice::<BTreeMap<u64, u64>>(&mwire, standard().with_limit_bytes(39)),
        Err(DecodeError::LimitExceeded)
    );

    // Adversarial len causing len * size_of::<(u64, u64)>() overflow MUST return LimitExceeded
    // without attempting any allocation.
    let huge_len = (u64::MAX / 16) + 1;
    let huge_wire = encode_to_vec(huge_len, standard()).unwrap();
    assert_eq!(
        decode_from_slice::<BTreeMap<u64, u64>>(&huge_wire, standard().with_limit_bytes(u64::MAX)),
        Err(DecodeError::LimitExceeded)
    );
    assert_eq!(
        decode_from_slice::<Vec<[u64; 4]>>(&huge_wire, standard().with_limit_bytes(u64::MAX)),
        Err(DecodeError::LimitExceeded)
    );
}

#[test]
fn vec_u8_streaming_vs_slice_reader_truncation_and_limit_semantics() {
    // SliceReader (`remaining_len() == Some`): short payload triggers fork tag 1 (InvalidBytesLength).
    let truncated = [5u8, 0xaa, 0xbb];
    assert_eq!(
        decode_from_slice::<Vec<u8>>(&truncated, standard()),
        Err(DecodeError::InvalidBytesLength)
    );

    // Streaming IoReader (`remaining_len() == None`): incrementally reads until EOF -> UnexpectedEnd.
    let mut dec = DecoderImpl::new(IoReader::new(Cursor::new(&truncated[..])), standard());
    assert_eq!(
        Vec::<u8>::decode(&mut dec),
        Err(DecodeError::UnexpectedEnd { additional: 1 })
    );

    // Both reject over-limit BEFORE reading payload bytes (LimitExceeded takes precedence).
    let mut lim_dec = DecoderImpl::new(
        IoReader::new(Cursor::new(&truncated[..])),
        standard().with_limit_bytes(12), // 8 (len) + 5 (elems) = 13 > 12
    );
    assert_eq!(
        Vec::<u8>::decode(&mut lim_dec),
        Err(DecodeError::LimitExceeded)
    );
}

#[test]
fn read_usize_fast_and_slow_both_report_expected_usize_tag_five() {
    // Node #115 `0x5821340` / `0x5822710`: both fast (len > 8) and slow (len <= 8) report expected=Usize.
    for (marker, found) in [(254u8, IntegerType::U128), (255u8, IntegerType::Reserved)] {
        let slow = [marker; 8];
        let mut dec_slow = DecoderImpl::new(SliceReader::new(&slow), standard());
        assert_eq!(
            usize::decode(&mut dec_slow),
            Err(DecodeError::InvalidIntegerType {
                expected: IntegerType::Usize,
                found,
            })
        );
        assert_eq!(dec_slow.reader().remaining().len(), 7);

        let fast = [marker; 9];
        let mut dec_fast = DecoderImpl::new(SliceReader::new(&fast), standard());
        assert_eq!(
            usize::decode(&mut dec_fast),
            Err(DecodeError::InvalidIntegerType {
                expected: IntegerType::Usize,
                found,
            })
        );
        assert_eq!(dec_fast.reader().remaining().len(), 9);
    }
}

#[test]
fn streaming_io_reader_rejects_invalid_varint_markers_across_all_integer_widths() {
    // u16 rejects 252/253/254/255
    for (m, found) in [
        (252u8, IntegerType::U32),
        (253, IntegerType::U64),
        (254, IntegerType::U128),
        (255, IntegerType::Reserved),
    ] {
        let mut d = DecoderImpl::new(IoReader::new(Cursor::new([m])), standard());
        assert_eq!(
            u16::decode(&mut d),
            Err(DecodeError::InvalidIntegerType {
                expected: IntegerType::U16,
                found,
            })
        );
    }

    // u32 rejects 253/254/255
    for (m, found) in [
        (253u8, IntegerType::U64),
        (254, IntegerType::U128),
        (255, IntegerType::Reserved),
    ] {
        let mut d = DecoderImpl::new(IoReader::new(Cursor::new([m])), standard());
        assert_eq!(
            u32::decode(&mut d),
            Err(DecodeError::InvalidIntegerType {
                expected: IntegerType::U32,
                found,
            })
        );
    }

    // u64 rejects 254/255
    for (m, found) in [(254u8, IntegerType::U128), (255, IntegerType::Reserved)] {
        let mut d = DecoderImpl::new(IoReader::new(Cursor::new([m])), standard());
        assert_eq!(
            u64::decode(&mut d),
            Err(DecodeError::InvalidIntegerType {
                expected: IntegerType::U64,
                found,
            })
        );
    }

    // u128 / i128 reject 255 as Reserved
    let mut du = DecoderImpl::new(IoReader::new(Cursor::new(&[255u8][..])), standard());
    assert_eq!(
        u128::decode(&mut du),
        Err(DecodeError::InvalidIntegerType {
            expected: IntegerType::U128,
            found: IntegerType::Reserved,
        })
    );
    let mut di = DecoderImpl::new(IoReader::new(Cursor::new(&[255u8][..])), standard());
    assert_eq!(
        i128::decode(&mut di),
        Err(DecodeError::InvalidIntegerType {
            expected: IntegerType::I128,
            found: IntegerType::Reserved,
        })
    );
}

#[test]
fn char_utf8_adversarial_overlong_surrogate_out_of_range_and_truncation() {
    // Valid 1/2/3/4-byte scalar values.
    for ch in ['\0', 'A', 'é', '€', '🦀', '\u{10FFFF}'] {
        let wire = encode_to_vec(ch, standard()).unwrap();
        let (dec, used) = decode_from_slice::<char>(&wire, standard()).unwrap();
        assert_eq!(dec, ch);
        assert_eq!(used, wire.len());
    }

    // Invalid UTF-8 sequences: continuation byte, overlong 2/3-byte, UTF-16 surrogate, > U+10FFFF, 0xF8.
    let bad_utf8: &[&[u8]] = &[
        &[0x80],
        &[0xBF],
        &[0xC0, 0xAF],
        &[0xE0, 0x80, 0xAF],
        &[0xED, 0xA0, 0x80],
        &[0xF4, 0x90, 0x80, 0x80],
        &[0xF8, 0x88, 0x80, 0x80],
        &[0xFF],
    ];
    for &raw in bad_utf8 {
        let err = decode_from_slice::<char>(raw, standard()).unwrap_err();
        assert_eq!(err.tag(), 7, "expected InvalidCharEncoding for {raw:02x?}");
    }

    // Truncated multi-byte UTF-8 reports exact UnexpectedEnd shortfall.
    assert_eq!(
        decode_from_slice::<char>(&[0xF0, 0x9F], standard()),
        Err(DecodeError::UnexpectedEnd { additional: 2 })
    );
    assert_eq!(
        decode_from_slice::<char>(&[0xE2, 0x82], standard()),
        Err(DecodeError::UnexpectedEnd { additional: 1 })
    );
}

#[test]
fn slice_writer_and_size_writer_overflow_boundaries() {
    let mut exact = [0u8; 9];
    let mut sw = SliceWriter::new(&mut exact);
    let mut enc = EncoderImpl::new(&mut sw, standard());
    enc.write_u64(u64::MAX).unwrap();
    assert_eq!(sw.bytes_written(), 9);
    assert_eq!(exact, [253, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);

    // 1 byte short fails with UnexpectedEnd.
    let mut short = [0u8; 8];
    let mut sw_short = SliceWriter::new(&mut short);
    let mut enc_short = EncoderImpl::new(&mut sw_short, standard());
    assert_eq!(
        enc_short.write_u64(u64::MAX),
        Err(EncodeError::UnexpectedEnd)
    );

    // SizeWriter exact fit at u64::MAX succeeds; 1 more byte overflows.
    let mut sz = SizeWriter::with_initial(u64::MAX - 9);
    let mut enc_sz = EncoderImpl::new(&mut sz, standard());
    enc_sz.write_u64(u64::MAX).unwrap();
    assert_eq!(enc_sz.writer().bytes_written, u64::MAX);
    assert_eq!(
        enc_sz.write_u8(0),
        Err(EncodeError::Other("size overflow"))
    );
    assert_eq!(sz.bytes_written, u64::MAX);
}
