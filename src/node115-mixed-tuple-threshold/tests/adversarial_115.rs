//! Node #115 boundary and adversarial tests for `node115-mixed-tuple-threshold` (Issue #3908).
#![forbid(unsafe_code)]

use node115_mixed_tuple_threshold::select;

#[test]
fn first_lane_is_signed_i32_while_later_lanes_are_unsigned() {
    // u32::MAX as i32 == -1 < 0, so left < right -> falls through to fallback branch.
    assert_eq!(select([u32::MAX, u32::MAX, u32::MAX], [0, 0, 0], 100, 0, 50), 0);
    // 0i32 >= -1i32 and t >= c -> 2.
    assert_eq!(select([0, 0, 0], [u32::MAX, u32::MAX, u32::MAX], 50, 999, 50), 2);
    // Signed i32::MIN (0x8000_0000) < i32::MAX (0x7fff_ffff).
    assert_eq!(select([0x8000_0000, 0, 0], [0x7fff_ffff, 0, 0], 100, 0, 0), 0);
    // Lane 1 and lane 2 compare unsigned: 0x8000_0000 > 0x7fff_ffff.
    assert_eq!(select([7, 0x8000_0000, 0], [7, 0x7fff_ffff, u32::MAX], 10, 999, 10), 2);
    assert_eq!(select([7, 5, 0x8000_0000], [7, 5, 0x7fff_ffff], 10, 999, 10), 2);
}

#[test]
fn primary_threshold_boundary_and_fallback_split() {
    // Exact equality left == right and t == c returns 2.
    assert_eq!(select([1, 2, 3], [1, 2, 3], 42, 100, 42), 2);
    // t == c - 1 fails primary branch and checks t >= x + 5000.
    assert_eq!(select([1, 2, 3], [1, 2, 3], 4999, 0, 5000), 0);
    assert_eq!(select([1, 2, 3], [1, 2, 3], 5000, 0, 5001), 1);
}

#[test]
fn fallback_saturating_add_5000_near_u64_max() {
    // x = u64::MAX - 4999 saturates x + 5000 to u64::MAX.
    let x = u64::MAX - 4999;
    assert_eq!(select([0, 0, 0], [1, 0, 0], u64::MAX - 1, x, 0), 0);
    assert_eq!(select([0, 0, 0], [1, 0, 0], u64::MAX, x, 0), 1);
    // x = u64::MAX also saturates to u64::MAX.
    assert_eq!(select([0, 0, 0], [1, 0, 0], u64::MAX - 1, u64::MAX, 0), 0);
    assert_eq!(select([0, 0, 0], [1, 0, 0], u64::MAX, u64::MAX, 0), 1);
}

#[test]
fn exact_fallback_boundary_at_x_plus_5000() {
    assert_eq!(select([0, 0, 0], [0, 0, 1], 5999, 1000, 0), 0);
    assert_eq!(select([0, 0, 0], [0, 0, 1], 6000, 1000, 0), 1);
}
