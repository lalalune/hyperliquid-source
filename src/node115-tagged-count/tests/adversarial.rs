//! Target-grounded and adversarial boundary tests for node #115 `tagged_count`
//! (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_tagged_count::tagged_count;

#[test]
fn tag_high_word_distinguishes_zero_from_low32_one_and_other() {
    // tag == 0 selects right (clamped by cap).
    assert_eq!(tagged_count(0, 100, 42, 50), 42);
    assert_eq!(tagged_count(0, 100, 42, 10), 10);

    // Nonzero tag with low 32 bits == 0 falls into default 0 arm (NOT tag==0!).
    assert_eq!(tagged_count(1u64 << 32, 100, 42, u64::MAX), 0);

    // Any tag with low 32 bits == 1 (including nonzero high word!) selects left.saturating_sub(right).
    assert_eq!(tagged_count(1, 100, 42, u64::MAX), 58);
    assert_eq!(tagged_count((1u64 << 32) | 1, 100, 42, u64::MAX), 58);
    assert_eq!(tagged_count((u32::MAX as u64) << 32 | 1, 100, 42, 20), 20);

    // Underflow saturates to 0.
    assert_eq!(tagged_count(1, 10, 42, u64::MAX), 0);
    assert_eq!(tagged_count(1, 0, u64::MAX, u64::MAX), 0);

    // Other low 32-bit tags always return 0 regardless of cap.
    for tag in [2u64, 3, u32::MAX as u64, u64::MAX] {
        assert_eq!(tagged_count(tag, u64::MAX, u64::MAX, u64::MAX), 0);
    }
}

#[test]
fn cap_zero_and_u64_max_extremes() {
    assert_eq!(tagged_count(0, u64::MAX, u64::MAX, 0), 0);
    assert_eq!(tagged_count(1, u64::MAX, 0, 0), 0);
    assert_eq!(tagged_count(0, 0, u64::MAX, u64::MAX), u64::MAX);
    assert_eq!(tagged_count(1, u64::MAX, 0, u64::MAX), u64::MAX);
}
