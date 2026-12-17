//! Node #115 target-grounded and adversarial tests for `node115-gossip-response-v2-envelope`
//! (`RE-005-gossip-response-v2-envelope-115`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_gossip_response_v2_envelope::{Error, ReadError, Record, Selection, decode_prefix};

#[test]
fn selects_other_variants_0_and_1_without_consuming_payload() {
    for variant in [0u32, 1u32] {
        let input = [variant as u8, 0xaa, 0xbb, 0xcc];
        let out = decode_prefix(&input, Some(10), 2);
        assert_eq!(out.result, Ok(Selection::OtherVariant(variant)));
        assert_eq!(out.remaining, &[0xaa, 0xbb, 0xcc]);
        assert_eq!(out.charged, 6);
    }
}

#[test]
fn decodes_variant2_none_and_some_with_inline_and_wide_tags() {
    // Variant 2, outer None, inline tag.
    let out_none = decode_prefix(&[2, 0, 0x77], Some(5), 0);
    assert_eq!(out_none.result, Ok(Selection::Variant2(None)));
    assert_eq!(out_none.remaining, &[0x77]);
    assert_eq!(out_none.charged, 5);

    // Variant 2 via non-minimal LE16 tag, outer Some, child with optional_value = None.
    // Charge: tag(4) + outer_opt(1) + 4*u64(32) + inner_opt(1) = 38.
    let input_some_none = [251, 2, 0, 1, 10, 20, 30, 40, 0, 0xee];
    let out_sn = decode_prefix(&input_some_none, Some(38), 0);
    assert_eq!(
        out_sn.result,
        Ok(Selection::Variant2(Some(Record {
            fields: [10, 20, 30, 40],
            optional_value: None,
        })))
    );
    assert_eq!(out_sn.remaining, &[0xee]);
    assert_eq!(out_sn.charged, 38);

    // Variant 2 via LE32 tag, outer Some, child with optional_value = Some(0x1234).
    // Charge: 4 + 1 + 32 + 1 + 8 = 46.
    let input_some_some = [252, 2, 0, 0, 0, 1, 1, 2, 3, 4, 1, 251, 0x34, 0x12, 0x55];
    let out_ss = decode_prefix(&input_some_some, Some(46), 0);
    assert_eq!(
        out_ss.result,
        Ok(Selection::Variant2(Some(Record {
            fields: [1, 2, 3, 4],
            optional_value: Some(0x1234),
        })))
    );
    assert_eq!(out_ss.remaining, &[0x55]);
    assert_eq!(out_ss.charged, 46);
}

#[test]
fn rejects_invalid_variant_and_invalid_outer_option_markers() {
    for bad_tag in [3u8, 4, 250] {
        let input = [bad_tag, 0];
        let out = decode_prefix(&input, Some(100), 0);
        assert_eq!(
            out.result,
            Err(Error::InvalidVariant {
                index: u32::from(bad_tag)
            })
        );
        assert_eq!(out.remaining, &[0]);
        assert_eq!(out.charged, 4);
    }

    for bad_opt in [2u8, 3, 255] {
        let input = [2, bad_opt, 0x99];
        let out = decode_prefix(&input, Some(100), 0);
        assert_eq!(
            out.result,
            Err(Error::InvalidOuterOption { found: bad_opt })
        );
        assert_eq!(out.remaining, &[0x99]);
        assert_eq!(out.charged, 5);
    }
}

#[test]
fn handles_truncation_limit_and_overflow_at_every_stage() {
    // Empty input.
    let empty = decode_prefix(&[], Some(10), 0);
    assert_eq!(
        empty.result,
        Err(Error::Read(ReadError::UnexpectedEnd { additional: 1 }))
    );
    assert_eq!(empty.charged, 4);

    // Truncated right after variant 2 tag (missing outer option byte).
    let trunc_opt = decode_prefix(&[2], Some(10), 0);
    assert_eq!(
        trunc_opt.result,
        Err(Error::Read(ReadError::UnexpectedEnd { additional: 1 }))
    );
    assert_eq!(trunc_opt.remaining, &[]);
    assert_eq!(trunc_opt.charged, 5);

    // Outer option charge overflows u64::MAX without wrapping.
    let ov_opt = decode_prefix(&[2, 0], Some(u64::MAX), u64::MAX - 4);
    assert_eq!(ov_opt.result, Err(Error::Read(ReadError::Limit)));
    assert_eq!(ov_opt.charged, u64::MAX);
    assert_eq!(ov_opt.remaining, &[0]);

    // Outer option exceeds limit by 1: commits charge (5) and leaves option byte unconsumed.
    let lim_opt = decode_prefix(&[2, 0], Some(4), 0);
    assert_eq!(lim_opt.result, Err(Error::Read(ReadError::Limit)));
    assert_eq!(lim_opt.charged, 5);
    assert_eq!(lim_opt.remaining, &[0]);

    // Child record error propagates as Error::Record with partial cursor/charge preserved.
    let bad_child = decode_prefix(&[2, 1, 1, 2, 3, 4, 9], Some(100), 0);
    assert!(matches!(bad_child.result, Err(Error::Record(_))));
    assert_eq!(bad_child.remaining, &[]);
    assert_eq!(bad_child.charged, 38);
}
