//! Node #115 target-grounded and adversarial tests for `node115-bulk-record-decoder`
//! (`0x5968840..0x5968980` and `0x58214b0..0x582153d`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_bulk_record_decoder::{Error, Record, decode_prefix};

fn encode_u64_varint(v: u64, out: &mut Vec<u8>) {
    if v < 251 {
        out.push(v as u8);
    } else if v <= u16::MAX as u64 {
        out.push(251);
        out.extend_from_slice(&(v as u16).to_le_bytes());
    } else if v <= u32::MAX as u64 {
        out.push(252);
        out.extend_from_slice(&(v as u32).to_le_bytes());
    } else {
        out.push(253);
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn sample_blob(seed: u8) -> [u8; 2048] {
    let mut blob = [0u8; 2048];
    for (i, b) in blob.iter_mut().enumerate() {
        *b = seed.wrapping_add((i.wrapping_mul(37) & 0xff) as u8);
    }
    blob
}

#[test]
fn decodes_all_varint_widths_and_preserves_blob_and_trailer() {
    let pairs: &[(u64, u64)] = &[
        (0, 0),
        (250, 251),
        (65_535, 65_536),
        (u32::MAX as u64, (u32::MAX as u64) + 1),
        (u64::MAX, 42),
    ];
    for (idx, &(f0, f1)) in pairs.iter().enumerate() {
        let blob = sample_blob((idx as u8).wrapping_mul(19));
        let trailer = [0xde, 0xad, 0xbe, 0xef];
        let mut input = Vec::new();
        encode_u64_varint(f0, &mut input);
        encode_u64_varint(f1, &mut input);
        input.extend_from_slice(&blob);
        input.extend_from_slice(&trailer);

        // Unlimited mode leaves charged untouched.
        let unlim = decode_prefix(&input, None, 77);
        assert_eq!(unlim.result, Ok(Record { bytes: blob, fields: [f0, f1] }));
        assert_eq!(unlim.remaining, &trailer);
        assert_eq!(unlim.charged, 77);

        // Limited mode charges 8 + 8 + 2048 = 2064 regardless of encoded scalar width.
        let exact_limit = 100 + 8 + 8 + 2048;
        let lim = decode_prefix(&input, Some(exact_limit), 100);
        assert_eq!(lim.result, Ok(Record { bytes: blob, fields: [f0, f1] }));
        assert_eq!(lim.remaining, &trailer);
        assert_eq!(lim.charged, exact_limit);
    }
}

#[test]
fn blob_limit_commits_charge_before_rejecting_and_retains_scalar_cursor() {
    let blob = sample_blob(3);
    let mut input = vec![7, 251, 0x01, 0x02];
    input.extend_from_slice(&blob);

    // Limit is 1 byte short of 10 + 8 + 8 + 2048 = 2074.
    let out = decode_prefix(&input, Some(2073), 10);
    assert_eq!(out.result, Err(Error::Limit));
    assert_eq!(out.charged, 2074);
    assert_eq!(out.remaining, &blob[..]);
}

#[test]
fn blob_charge_overflow_does_not_wrap_charged() {
    let blob = sample_blob(5);
    let mut input = vec![1, 2];
    input.extend_from_slice(&blob);

    // After two scalars (+16), charged = u64::MAX - 2047; +2048 overflows.
    let initial = u64::MAX - 2047 - 16;
    let out = decode_prefix(&input, Some(u64::MAX), initial);
    assert_eq!(out.result, Err(Error::Limit));
    assert_eq!(out.charged, u64::MAX - 2047);
    assert_eq!(out.remaining, &blob[..]);
}

#[test]
fn short_blob_does_not_consume_blob_but_retains_scalar_advances_and_blob_charge() {
    for short_len in [0usize, 1, 1024, 2047] {
        let mut input = vec![250, 251, 0x34, 0x12];
        let payload_start = input.len();
        input.extend(std::iter::repeat_n(0xaa, short_len));

        let out = decode_prefix(&input, Some(5000), 10);
        assert_eq!(
            out.result,
            Err(Error::UnexpectedEnd {
                additional: (2048 - short_len) as u64
            })
        );
        assert_eq!(out.remaining, &input[payload_start..]);
        assert_eq!(out.charged, 10 + 8 + 8 + 2048);
    }
}

#[test]
fn invalid_scalar_markers_project_native_expected_raw_five() {
    // Field 0 invalid marker 254 / 255.
    for (marker, expected_found) in [(254u8, 4u8), (255u8, 12u8)] {
        let input = [marker, 0, 0, 0, 0, 0, 0, 0, 0];
        let out = decode_prefix(&input, Some(100), 0);
        assert_eq!(
            out.result,
            Err(Error::Invalid {
                expected_raw: 5,
                found_raw: expected_found,
            })
        );
        assert_eq!(out.charged, 8);
    }

    // Field 1 invalid marker preserves field 0 consumption and charge.
    let input = [9u8, 254u8, 0, 0, 0, 0, 0, 0, 0, 0];
    let out = decode_prefix(&input, Some(100), 0);
    assert_eq!(
        out.result,
        Err(Error::Invalid {
            expected_raw: 5,
            found_raw: 4,
        })
    );
    assert_eq!(out.charged, 16);
    assert_eq!(out.remaining.len(), 9);
}

#[test]
fn empty_and_truncated_scalar_inputs_report_shortfall() {
    let empty = decode_prefix(&[], Some(100), 0);
    assert_eq!(empty.result, Err(Error::UnexpectedEnd { additional: 1 }));
    assert_eq!(empty.charged, 8);
    assert_eq!(empty.remaining, &[]);

    // Field 0 valid, field 1 truncated LE64 (marker 253 + 3 bytes -> needs 5 more).
    let input = [5u8, 253, 1, 2, 3];
    let trunc = decode_prefix(&input, None, 0);
    assert_eq!(trunc.result, Err(Error::UnexpectedEnd { additional: 5 }));
}
