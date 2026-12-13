//! RE-008, node #115. Synthetic wire data only.
use node115_consensus::{SignatureReadError::*, decode_signature_prefix};

#[test]
fn limb_boundaries_and_uninterpreted_recovery() {
    let wire = [
        0, 250, 251, 251, 0, 251, 255, 255, 252, 0, 0, 1, 0, 252, 255, 255, 255, 255, 253, 0, 0, 0,
        0, 1, 0, 0, 0, 253, 255, 255, 255, 255, 255, 255, 255, 255, 255, 17, 18,
    ];
    let mut expected = [0; 65];
    for (i, n) in [
        0u64,
        250,
        251,
        65535,
        65536,
        u32::MAX as u64,
        1 << 32,
        u64::MAX,
    ]
    .into_iter()
    .enumerate()
    {
        expected[8 * i..8 * i + 8].copy_from_slice(&n.to_le_bytes());
    }
    expected[64] = 255;
    for (limit, charged, end) in [(Some(72), 7, 72), (None, u64::MAX, u64::MAX)] {
        let read = decode_signature_prefix(&wire, limit, charged);
        assert_eq!(read.result, Ok(expected));
        assert_eq!(read.remaining, &[17, 18]);
        assert_eq!(read.charged, end);
    }
}

#[test]
fn both_precharges_and_final_byte_have_distinct_failure_points() {
    let input = [0, 1, 2, 3, 4, 5, 6, 7, 8];
    for limit in 0..65 {
        let read = decode_signature_prefix(&input, Some(limit), 0);
        let (consumed, charged) = match limit {
            0..=31 => (0, 32),
            32..=63 => (4, 64),
            _ => (8, 65),
        };
        assert_eq!(read.result, Err(Limit));
        assert_eq!(read.remaining, &input[consumed..]);
        assert_eq!(read.charged, charged);
    }
    for (prior, n) in [(u64::MAX - 31, 0), (u64::MAX - 63, 4), (u64::MAX - 64, 8)] {
        let read = decode_signature_prefix(&input, Some(u64::MAX), prior);
        assert_eq!(read.result, Err(Limit));
        assert_eq!(read.remaining, &input[n..]);
        assert_eq!(read.charged, prior + 8 * n as u64);
    }
}

#[test]
fn short_reads_commit_the_marker_and_keep_the_unread_payload() {
    for i in 0..8 {
        for (tag, width) in [(251, 2), (252, 4), (253, 8)] {
            for len in 0..width {
                let mut data = vec![0; i];
                data.push(tag);
                data.extend(vec![7; len]);
                let read = decode_signature_prefix(&data, Some(65), 0);
                assert_eq!(
                    read.result,
                    Err(UnexpectedEnd {
                        additional: (width - len) as u64
                    })
                );
                assert_eq!(read.remaining, &data[i + 1..]);
                assert_eq!(read.charged, if i < 4 { 32 } else { 64 });
            }
        }
    }
    for n in 0..=8 {
        let read = decode_signature_prefix(&[0; 8][..n], Some(65), 0);
        assert_eq!(read.result, Err(UnexpectedEnd { additional: 1 }));
        assert!(read.remaining.is_empty());
        assert_eq!(
            read.charged,
            match n {
                0..=3 => 32,
                4..=7 => 64,
                _ => 65,
            }
        );
    }
}

#[test]
fn fast_and_slow_invalid_markers_and_nonminimal_payloads() {
    for i in 0..8 {
        for (marker, found_raw) in [(254, 4), (255, 12)] {
            for (len, expected_raw, skip) in [(8, 3, 1), (9, 2, 0)] {
                let mut input = vec![0; i + len];
                input[i] = marker;
                let read = decode_signature_prefix(&input, Some(65), 0);
                assert_eq!(
                    read.result,
                    Err(Invalid {
                        expected_raw,
                        found_raw
                    })
                );
                assert_eq!(read.remaining, &input[i + skip..]);
                assert_eq!(read.charged, if i < 4 { 32 } else { 64 });
            }
        }
    }
    let read = decode_signature_prefix(&[251, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2], None, 0);
    let mut expected = [0; 65];
    expected[0] = 1;
    expected[64] = 2;
    assert_eq!(read.result, Ok(expected));
}
