use node115_bounded_offset::bounded_offset;

#[test]
fn zero_length_dominates_all_capacity_and_head_extremes() {
    for capacity in [0, 1, 8, u64::MAX - 1, u64::MAX] {
        for head in [0, 1, capacity, capacity.wrapping_add(1), u64::MAX] {
            assert_eq!(bounded_offset(capacity, head, 0), (1, 0));
        }
    }
}

#[test]
fn head_equals_capacity_seam_and_length_one_clamp() {
    assert_eq!(bounded_offset(16, 15, 100), (0, 1));
    assert_eq!(bounded_offset(16, 16, 100), (0, 16));
    assert_eq!(bounded_offset(16, 17, 100), (0, 15));
    assert_eq!(bounded_offset(16, 32, 100), (0, 0));
    assert_eq!(bounded_offset(16, 33, 100), (0, 99));

    for (c, h) in [(0, 0), (1, 0), (16, 16), (u64::MAX, 0), (0, u64::MAX)] {
        assert_eq!(bounded_offset(c, h, 1), (0, 0));
    }
}
