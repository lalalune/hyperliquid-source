use node115_assets::{Pdi, PerpAsset};

#[test]
fn rejects_both_native_allocation_size_failures() {
    // At 2^60 the size exceeds isize::MAX. At 2^61 the byte count wraps to zero.
    for n in [1 << 60, 1 << 61, u64::MAX] {
        assert_eq!(Pdi(0).perp_range(0, n), None);
    }
}

#[test]
fn empty_skips_multiply_and_late_carry_discards_prefix() {
    assert_eq!(Pdi(u64::MAX).perp_range(4, 4), Some(vec![]));
    assert_eq!(Pdi(u64::MAX).perp_range(4, 5), None);
    let last = u64::MAX - 10_000;
    assert_eq!(
        Pdi(1).perp_range(last, last + 1),
        Some(vec![PerpAsset(u64::MAX)])
    );
    assert_eq!(Pdi(1).perp_range(last, last + 2), None);
}
