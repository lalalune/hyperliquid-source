//! RE-008, Linux x86-64 #115, 0x5968f10 and 0x58258f0.
use node115_consensus::{
    SignatureReadError::{Invalid, Limit, UnexpectedEnd},
    certificate_caller::{Block, Parent, TimeoutRow, Timestamp, serialize_variant_zero},
    decode_optional_certificate_prefix, decode_timeout_certificate_prefix as read,
};

fn header() -> Vec<u8> {
    let mut bytes = vec![9, 1, 2, 3, 4, 5];
    bytes.extend(0..32);
    bytes.push(0); // empty QC voter vector
    bytes
}

fn row(bytes: &mut Vec<u8>, key: u8, round: u8, tag: u8) {
    bytes.extend([key; 20]);
    bytes.push(round);
    bytes.extend([tag; 8]);
    bytes.push(tag);
}

#[test]
fn composite_parent_preserves_following_qc_and_wide_fields() {
    let mut bytes = vec![251, 251, 0];
    bytes.extend(&header()[1..38]);
    bytes.push(1);
    bytes.extend([0x99; 20]);
    bytes.extend([7; 9]);
    bytes.push(1);
    bytes.extend([0x33; 20]);
    bytes.extend([252, 0, 0, 1, 0, 253]);
    bytes.extend([255; 8]);
    bytes.extend([2, 3, 4, 5, 6, 7, 8, 0xa5]);
    let next = bytes.len();
    bytes.push(1);
    bytes.extend(&header()[1..]);
    bytes.extend([88, 99]);

    let first = read(&bytes, Some(292), 7);
    assert_eq!(first.charged, 281);
    assert_eq!(first.remaining, &bytes[next..]);
    let tc = first.result.unwrap();
    assert_eq!(tc.round, 251);
    assert_eq!(tc.high_qc.f30, 3);
    assert_eq!(tc.high_qc.sigs.len(), 1);
    let [vote] = &tc.signatures[..] else { panic!() };
    assert_eq!(vote.signer, [0x33; 20]);
    assert_eq!(vote.high_qc_round, 65536);
    assert_eq!(vote.signature[..8], [255; 8]);
    assert_eq!(vote.signature[56], 8);
    assert_eq!(vote.signature[64], 0xa5);
    let last = decode_optional_certificate_prefix(first.remaining, Some(362), first.charged);
    assert_eq!(last.remaining, &[88, 99]);
    assert_eq!(last.charged, 362);
    let block = Block {
        address: [0; 20],
        hashes: Vec::new(),
        timestamp: Timestamp {
            seconds: 0,
            nanos: 0,
        },
        parent: Parent::Composite {
            round: tc.round,
            primary: tc.high_qc,
            timeout_rows: vec![TimeoutRow {
                key: vote.signer,
                value: vote.high_qc_round,
                signature: vote.signature,
            }],
            optional: last.result.unwrap(),
        },
    };
    assert_eq!(
        &serialize_variant_zero(&block)[25..],
        &bytes[..bytes.len() - 2]
    );
}

#[test]
fn transient_row_charge_and_short_input() {
    let mut bytes = header();
    bytes.push(2);
    row(&mut bytes, 7, 2, 9);
    row(&mut bytes, 8, 1, 6);
    // Limit is checked after adding the entire vector reservation.
    for (limit, charged, consumed) in [
        (7, 8, 0),
        (47, 48, 5),
        (79, 80, 6),
        (87, 88, 38),
        (95, 96, 39),
        (303, 304, 40),
    ] {
        let r = read(&bytes, Some(limit), 0);
        assert_eq!(r.result, Err(Limit));
        assert_eq!((r.charged, r.remaining), (charged, &bytes[consumed..]));
    }
    for (end, charged, consumed, missing) in [
        (40, 220, 40, 20),
        (59, 220, 40, 1),
        (60, 228, 60, 1),
        (61, 260, 61, 1),
        (65, 292, 65, 1),
        (69, 293, 69, 1),
        (70, 209, 70, 20),
        (90, 217, 90, 1),
        (99, 282, 99, 1),
    ] {
        let r = read(&bytes[..end], Some(304), 0);
        assert_eq!(
            r.result,
            Err(UnexpectedEnd {
                additional: missing
            }),
            "prefix {end}"
        );
        assert_eq!(
            (r.charged, r.remaining),
            (charged, &bytes[consumed..end]),
            "prefix {end}"
        );
    }
    let r = read(&bytes, Some(304), 0);
    assert_eq!(r.charged, 282);
    assert_eq!(r.result.unwrap().signatures.len(), 2);
}

#[test]
fn invalid_round_and_huge_counts_leave_error_state() {
    let mut bytes = header();
    bytes.push(1);
    row(&mut bytes, 7, 255, 2);
    let r = read(&bytes, Some(200), 0);
    assert!(matches!(r.result, Err(Invalid { .. })));
    assert_eq!(r.charged, 124);
    assert_eq!(r.remaining, &bytes[60..]);
    for n in [u64::MAX / 104, u64::MAX / 104 + 1, u64::MAX] {
        let mut bytes = header();
        bytes.push(253);
        bytes.extend(n.to_le_bytes());
        bytes.extend([1, 2]);
        let limited = read(&bytes, Some(u64::MAX), 0);
        assert_eq!(limited.result, Err(Limit));
        assert_eq!(limited.charged, 96);
        assert_eq!(limited.remaining, &[1, 2]);
        let unlimited = read(&bytes, None, u64::MAX);
        assert_eq!(unlimited.result, Err(UnexpectedEnd { additional: 18 }));
        assert_eq!(unlimited.charged, u64::MAX);
        assert_eq!(unlimited.remaining, &[1, 2]);
    }
}

#[test]
fn retains_last_complete_vote_across_sort_and_storage_thresholds() {
    for n in [0, 1, 19, 20, 21, 63, 64, 65, 128] {
        let mut bytes = header();
        bytes.push(if n == 0 { 0 } else { n + 1 });
        for k in (0..n).rev() {
            row(&mut bytes, k, 19, k);
        }
        if n > 0 {
            row(&mut bytes, 0, 2, 199);
        }
        let r = read(&bytes, None, 13);
        assert_eq!(r.charged, 13);
        assert!(r.remaining.is_empty());
        let tc = r.result.unwrap();
        assert_eq!(tc.signatures.len(), usize::from(n));
        for (i, vote) in tc.signatures.iter().enumerate() {
            assert_eq!(vote.signer, [i as u8; 20]);
            let tag = if i == 0 { 199 } else { i as u8 };
            assert_eq!(vote.high_qc_round, if i == 0 { 2 } else { 19 });
            for limb in vote.signature[..64].chunks_exact(8) {
                assert_eq!(limb, u64::from(tag).to_le_bytes());
            }
            assert_eq!(vote.signature[64], tag);
        }
    }
}
