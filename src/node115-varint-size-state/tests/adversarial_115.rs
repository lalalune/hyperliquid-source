//! Node #115 boundary and adversarial tests for `node115-varint-size-state`
//! (`0x5822850`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_varint_size_state::{SizeOverflow, count_u32, count_u64};

#[test]
fn counts_every_width_threshold_for_u32_and_u64() {
    let u32_cases: &[(u32, u64)] = &[
        (0, 1),
        (250, 1),
        (251, 3),
        (65_535, 3),
        (65_536, 5),
        (u32::MAX, 5),
    ];
    for &(v, w) in u32_cases {
        let mut c = 10;
        assert_eq!(count_u32(v, &mut c), Ok(()));
        assert_eq!(c, 10 + w);
    }

    let u64_cases: &[(u64, u64)] = &[
        (0, 1),
        (250, 1),
        (251, 3),
        (65_535, 3),
        (65_536, 5),
        (u32::MAX as u64, 5),
        ((u32::MAX as u64) + 1, 9),
        (u64::MAX, 9),
    ];
    for &(v, w) in u64_cases {
        let mut c = 100;
        assert_eq!(count_u64(v, &mut c), Ok(()));
        assert_eq!(c, 100 + w);
    }
}

#[test]
fn overflow_commits_marker_increment_before_payload_overflow() {
    // At u64::MAX, marker (+1) overflows immediately without mutating counter.
    let mut c_max = u64::MAX;
    assert_eq!(count_u64(0, &mut c_max), Err(SizeOverflow));
    assert_eq!(c_max, u64::MAX);

    // For 3-byte value (251) at u64::MAX - 2: marker (+1 -> u64::MAX - 1) commits, +2 overflows.
    let mut c3 = u64::MAX - 2;
    assert_eq!(count_u64(251, &mut c3), Err(SizeOverflow));
    assert_eq!(c3, u64::MAX - 1);

    // For 5-byte value (65_536) at u64::MAX - 4: marker (+1 -> u64::MAX - 3) commits, +4 overflows.
    let mut c5 = u64::MAX - 4;
    assert_eq!(count_u32(65_536, &mut c5), Err(SizeOverflow));
    assert_eq!(c5, u64::MAX - 3);

    // For 9-byte value (u64::MAX) at u64::MAX - 8: marker (+1 -> u64::MAX - 7) commits, +8 overflows.
    let mut c9 = u64::MAX - 8;
    assert_eq!(count_u64(u64::MAX, &mut c9), Err(SizeOverflow));
    assert_eq!(c9, u64::MAX - 7);

    // Exact fit at u64::MAX - 9 succeeds.
    let mut c_ok = u64::MAX - 9;
    assert_eq!(count_u64(u64::MAX, &mut c_ok), Ok(()));
    assert_eq!(c_ok, u64::MAX);
}
