//! Node #115 target-grounded and adversarial tests for `node115-client-blocks-error`
//! (`0x5aac7c0` nested `ClientBlocksError`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_client_blocks_error::{Error, ReadError, Value, decode_prefix};

#[test]
fn decodes_all_unit_variants_inline_and_wide_tags() {
    for index in [0u32, 2, 3, 4] {
        let trailer = [0x99, 0x88];
        // Inline tag.
        let mut inline = vec![index as u8];
        inline.extend_from_slice(&trailer);
        let out = decode_prefix(&inline, Some(4), 0);
        assert_eq!(out.result, Ok(Value { index, fields: None }));
        assert_eq!(out.remaining, &trailer);
        assert_eq!(out.charged, 4);

        // Non-minimal LE16 tag (marker 251).
        let mut wide16 = vec![251];
        wide16.extend_from_slice(&(index as u16).to_le_bytes());
        wide16.extend_from_slice(&trailer);
        let out16 = decode_prefix(&wide16, Some(10), 6);
        assert_eq!(out16.result, Ok(Value { index, fields: None }));
        assert_eq!(out16.remaining, &trailer);
        assert_eq!(out16.charged, 10);

        // Non-minimal LE32 tag (marker 252).
        let mut wide32 = vec![252];
        wide32.extend_from_slice(&index.to_le_bytes());
        wide32.extend_from_slice(&trailer);
        let out32 = decode_prefix(&wide32, None, 13);
        assert_eq!(out32.result, Ok(Value { index, fields: None }));
        assert_eq!(out32.remaining, &trailer);
        assert_eq!(out32.charged, 13);
    }
}

#[test]
fn decodes_all_two_field_variants_and_charges_twenty_bytes() {
    for index in [1u32, 5, 6] {
        let mut input = vec![index as u8, 251, 0x34, 0x12, 253];
        input.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        input.push(0xff);

        let out = decode_prefix(&input, Some(20), 0);
        assert_eq!(
            out.result,
            Ok(Value {
                index,
                fields: Some([0x1234, 0x0102_0304_0506_0708]),
            })
        );
        assert_eq!(out.remaining, &[0xff]);
        assert_eq!(out.charged, 20);
    }
}

#[test]
fn rejects_out_of_range_variant_indices_after_consuming_tag() {
    let cases: &[(&[u8], u32, usize)] = &[
        (&[7, 0xaa], 7, 1),
        (&[250, 0xbb], 250, 1),
        (&[251, 0x07, 0x00, 0xcc], 7, 1),
        (&[252, 0xff, 0xff, 0xff, 0xff, 0xdd], u32::MAX, 1),
    ];
    for &(input, expected_index, rem_len) in cases {
        let out = decode_prefix(input, Some(100), 10);
        assert_eq!(
            out.result,
            Err(Error::InvalidVariant {
                index: expected_index
            })
        );
        assert_eq!(out.remaining.len(), rem_len);
        assert_eq!(out.charged, 14);
    }
}

#[test]
fn tag_invalid_markers_and_slow_vs_fast_cursor_advance() {
    // Slow path (len <= 4): consumes marker byte even on Invalid.
    for (marker, found_raw) in [(253u8, 3u8), (254u8, 4u8), (255u8, 12u8)] {
        let slow = [marker, 1, 2, 3];
        let out_slow = decode_prefix(&slow, Some(100), 0);
        assert_eq!(
            out_slow.result,
            Err(Error::Read(ReadError::Invalid {
                expected_raw: 2,
                found_raw,
            }))
        );
        assert_eq!(out_slow.remaining, &slow[1..]);
        assert_eq!(out_slow.charged, 4);

        // Fast path (len > 4): leaves cursor at marker byte on Invalid.
        let fast = [marker, 1, 2, 3, 4];
        let out_fast = decode_prefix(&fast, Some(100), 0);
        assert_eq!(
            out_fast.result,
            Err(Error::Read(ReadError::Invalid {
                expected_raw: 2,
                found_raw,
            }))
        );
        assert_eq!(out_fast.remaining, &fast[..]);
        assert_eq!(out_fast.charged, 4);
    }
}

#[test]
fn truncated_tags_and_fields_preserve_partial_state() {
    // Empty input.
    let empty = decode_prefix(&[], Some(10), 0);
    assert_eq!(
        empty.result,
        Err(Error::Read(ReadError::UnexpectedEnd { additional: 1 }))
    );
    assert_eq!(empty.charged, 4);

    // Truncated LE32 tag (marker 252 + 2 bytes => len 3 <= 4 slow path advances 1 byte).
    let trunc_tag = decode_prefix(&[252, 0x01, 0x02], Some(10), 0);
    assert_eq!(
        trunc_tag.result,
        Err(Error::Read(ReadError::UnexpectedEnd { additional: 2 }))
    );
    assert_eq!(trunc_tag.remaining, &[0x01, 0x02]);
    assert_eq!(trunc_tag.charged, 4);

    // Variant 5 with first u64 present and second u64 missing.
    let trunc_f2 = decode_prefix(&[5, 42], Some(100), 0);
    assert_eq!(
        trunc_f2.result,
        Err(Error::Read(ReadError::UnexpectedEnd { additional: 1 }))
    );
    assert_eq!(trunc_f2.remaining, &[]);
    assert_eq!(trunc_f2.charged, 20);
}

#[test]
fn limit_and_overflow_guards_on_tag_and_fields() {
    // Tag overflow does not wrap charged.
    let ov = decode_prefix(&[0], Some(u64::MAX), u64::MAX - 3);
    assert_eq!(ov.result, Err(Error::Read(ReadError::Limit)));
    assert_eq!(ov.charged, u64::MAX - 3);
    assert_eq!(ov.remaining, &[0]);

    // Tag exceeds limit: commits charged (+4) and stops before consuming input.
    let lim_tag = decode_prefix(&[0], Some(3), 0);
    assert_eq!(lim_tag.result, Err(Error::Read(ReadError::Limit)));
    assert_eq!(lim_tag.charged, 4);
    assert_eq!(lim_tag.remaining, &[0]);

    // Field 2 exceeds limit after tag (+4) and field 1 (+8) succeed.
    let lim_f2 = decode_prefix(&[6, 10, 20], Some(19), 0);
    assert_eq!(lim_f2.result, Err(Error::Read(ReadError::Limit)));
    assert_eq!(lim_f2.charged, 20);
    assert_eq!(lim_f2.remaining, &[20]);
}
