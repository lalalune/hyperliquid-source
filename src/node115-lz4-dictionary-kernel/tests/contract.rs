//! Target-grounded boundary and adversarial tests for node #115's LZ4
//! dictionary probe kernels (RE-012-lz4-dictionary-kernel-115, VAs 0x477e950 / 0x477f040).

use node115_lz4_dictionary_kernel::{
    BeforeProbe, Probe, Verdict, large_bucket, large_probe, small_bucket, small_probe,
};

#[test]
fn hash_bucket_constants_match_target_multipliers() {
    let w4 = [0x11, 0x22, 0x33, 0x44];
    let expected_small = (u32::from_le_bytes(w4).wrapping_mul(0x9e37_79b1) >> 20) as usize;
    assert_eq!(small_bucket(w4), expected_small);
    assert!(small_bucket(w4) < 4096);

    let w8 = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let expected_large = (u64::from_le_bytes(w8).wrapping_mul(0xcf1b_bcdc_bb00_0000) >> 52) as usize;
    assert_eq!(large_bucket(w8), expected_large);
    assert!(large_bucket(w8) < 4096);

    assert_eq!(small_bucket([0; 4]), 0);
    assert_eq!(large_bucket([0; 8]), 0);
}

#[test]
fn before_probe_rejects_short_source_tail_position_and_origin_overflow() {
    let mut small = [0u16; 4096];
    let mut large = [0u32; 4096];

    // Source shorter than 12 bytes
    assert_eq!(small_probe(&mut small, &[1; 11], 0, 0), Err(BeforeProbe::InvalidPosition));
    assert_eq!(large_probe(&mut large, &[1; 11], 0, 0), Err(BeforeProbe::InvalidPosition));

    // Exact boundary: len == 12, position == 0 is allowed, position == 1 is rejected
    let src12 = [0xABu8; 12];
    assert_eq!(small_probe(&mut small, &src12, 1, 0), Err(BeforeProbe::InvalidPosition));
    assert_eq!(large_probe(&mut large, &src12, 1, 0), Err(BeforeProbe::InvalidPosition));
    assert!(small.iter().all(|&x| x == 0));
    assert!(large.iter().all(|&x| x == 0));

    // Origin + position overflow leaves table untouched
    let src16 = [0x5Au8; 16];
    assert_eq!(
        small_probe(&mut small, &src16, 4, u64::MAX - 3),
        Err(BeforeProbe::AbsoluteOverflow)
    );
    assert_eq!(
        large_probe(&mut large, &src16, 4, u64::MAX - 3),
        Err(BeforeProbe::AbsoluteOverflow)
    );
    assert!(small.iter().all(|&x| x == 0));
    assert!(large.iter().all(|&x| x == 0));
}

#[test]
fn small_probe_records_bucket_even_on_non_match_and_finds_four_byte_match() {
    let mut table = [0u16; 4096];
    let mut src = vec![0u8; 32];
    src[0..4].copy_from_slice(b"ABCD");
    src[8..12].copy_from_slice(b"ABCD");

    // Origin = 100 -> first probe sees previous 0 (< origin => BeforeOrigin) and stores 100
    let b = small_bucket(*b"ABCD");
    let first = small_probe(&mut table, &src, 0, 100).unwrap();
    assert_eq!(
        first,
        Probe {
            bucket: b,
            previous: 0,
            stored: 100,
            verdict: Verdict::BeforeOrigin,
        }
    );
    assert_eq!(table[b], 100);

    // Second probe at position 8 (absolute 108) matches candidate 0 at distance 8
    let second = small_probe(&mut table, &src, 8, 100).unwrap();
    assert_eq!(
        second,
        Probe {
            bucket: b,
            previous: 100,
            stored: 108,
            verdict: Verdict::Match {
                candidate: 0,
                distance: 8,
            },
        }
    );
    assert_eq!(table[b], 108);
}

#[test]
fn verdict_boundaries_candidate_ahead_too_far_and_different() {
    let mut src = vec![0u8; 70_000];
    src[0..8].copy_from_slice(b"MATCH123");
    src[65_535..65_543].copy_from_slice(b"MATCH123");

    let mut table = [0u32; 4096];
    let b = large_bucket(*b"MATCH123");

    // Candidate ahead of current absolute position -> CandidateAhead, bucket still overwritten
    table[b] = 500;
    let ahead = large_probe(&mut table, &src, 0, 100).unwrap();
    assert_eq!(ahead.verdict, Verdict::CandidateAhead);
    assert_eq!(table[b], 100);

    // Max valid distance 65_535 -> Match
    let max_ok = large_probe(&mut table, &src, 65_535, 100).unwrap();
    assert_eq!(
        max_ok.verdict,
        Verdict::Match {
            candidate: 0,
            distance: 65_535,
        }
    );

    // Distance == 65_536 -> TooFar (place pattern at 65_536 without overlapping 65_535)
    let mut src_far = vec![0u8; 70_000];
    src_far[0..8].copy_from_slice(b"MATCH123");
    src_far[65_536..65_544].copy_from_slice(b"MATCH123");
    table[b] = 100;
    let too_far = large_probe(&mut table, &src_far, 65_536, 100).unwrap();
    assert_eq!(too_far.verdict, Verdict::TooFar);
    assert_eq!(table[b], 65_636);

    // Hash collision with different 4-byte prefix -> Different
    let mut diff_src = vec![0u8; 32];
    diff_src[0..8].copy_from_slice(b"XXXX1111");
    diff_src[8..16].copy_from_slice(b"YYYY2222");
    let b_diff = large_bucket(*b"YYYY2222");
    table[b_diff] = 100; // points at candidate 0 ("XXXX")
    let diff = large_probe(&mut table, &diff_src, 8, 100).unwrap();
    assert_eq!(diff.verdict, Verdict::Different);
    assert_eq!(table[b_diff], 108);
}

#[test]
fn large_probe_hashes_eight_bytes_but_compares_only_first_four() {
    // Two positions with identical 8-byte hash bucket (identical bytes here, then mutate byte 4..8 on candidate)
    let mut src = vec![0u8; 32];
    src[0..8].copy_from_slice(b"SAMEaaaa");
    src[8..16].copy_from_slice(b"SAMEbbbb");
    let mut table = [0u32; 4096];
    let b = large_bucket(*b"SAMEbbbb");
    table[b] = 0; // force bucket to point to candidate 0 ("SAMEaaaa")

    let res = large_probe(&mut table, &src, 8, 0).unwrap();
    assert_eq!(
        res.verdict,
        Verdict::Match {
            candidate: 0,
            distance: 8,
        }
    );
}
