//! Node #115 boundary and adversarial tests for `node115-ring-span` (Issue #3908).
#![forbid(unsafe_code)]

use node115_ring_span::descriptor;

#[test]
fn sentinel_present_vs_absent_zeroes_residual_when_b_is_zero() {
    let sentinel = 1u64 << 63;
    assert_eq!(
        descriptor([sentinel, 0, 0xdead, 0xbeef]),
        [0, 0, 0, 0xdead, 0, 0, 0, 0xdead, 0]
    );
    assert_eq!(
        descriptor([sentinel, 0x1000, 0xdead, 0xbeef]),
        [1, 0, 0x1000, 0xdead, 1, 0, 0x1000, 0xdead, 0xbeef]
    );
}

#[test]
fn zero_count_returns_empty_spans_at_base_pointer() {
    let base = 0x5000u64;
    let out = descriptor([16, base, 9, 0]);
    assert_eq!(out, [2, base, base, base, base, 0, base, base, 0]);
}

#[test]
fn wrapping_pointer_stride_arithmetic_near_u64_max() {
    let base = u64::MAX - 20;
    let out = descriptor([4, base, 1, 2]);
    assert_eq!(out[0], 2);
    assert_eq!(out[1], base.wrapping_add(48));
    assert_eq!(out[2], base.wrapping_add(3 * 48));
    assert_eq!(out[6], out[2]);
    assert_eq!(out[8], 0);
}
