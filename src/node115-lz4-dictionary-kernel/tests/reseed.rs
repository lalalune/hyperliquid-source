#[path = "../src/reseed.rs"]
mod reseed;
use node115_lz4_dictionary_kernel::{Verdict, large_probe, small_probe};
use reseed::{SeedError::*, *};

#[test]
fn reseed_then_probe_uses_the_updated_cell() {
    let input = [7; 32];
    let mut small = [u16::MAX; 4096];
    let mut large = [u32::MAX; 4096];
    let s = small_reseed(&mut small, &input, 11, 100).unwrap();
    let l = large_reseed(&mut large, &input, 11, 100).unwrap();
    for (bucket, probe) in [
        (s, small_probe(&mut small, &input, 11, 100).unwrap()),
        (l, large_probe(&mut large, &input, 11, 100).unwrap()),
    ] {
        assert_eq!(probe.bucket, bucket);
        assert_eq!(probe.previous, 109);
        assert_eq!(
            probe.verdict,
            Verdict::Match {
                candidate: 9,
                distance: 2
            }
        );
    }
}

#[test]
fn reseed_checks_load_before_origin_and_truncates_only_after_addition() {
    let input = [0; 14];
    let mut table = [3u32; 4096];
    for (end, expected) in [
        (1, EndUnderflow),
        (usize::MAX, LoadEndOverflow),
        (9, OutsideSource),
        (8, AbsoluteOverflow),
    ] {
        assert_eq!(
            large_reseed(&mut table, &input, end, u64::MAX),
            Err(expected)
        );
        assert_eq!(table, [3; 4096]);
    }
    assert_eq!(large_reseed(&mut table, &input, 8, u32::MAX as u64), Ok(0));
    assert_eq!(table[0], 5);
    let mut small = [3u16; 4096];
    assert_eq!(small_reseed(&mut small, &input, 8, u16::MAX as u64), Ok(0));
    assert_eq!(small[0], 5);
}
