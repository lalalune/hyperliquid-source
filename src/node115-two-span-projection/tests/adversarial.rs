use node115_two_span_projection::project;

#[test]
fn zero_count_and_exact_split_seam() {
    for (c, b, h) in [(0, 0, 0), (0, u64::MAX, u64::MAX), (10, 42, 99)] {
        assert_eq!(project(c, b, h, 0), [b; 4]);
    }

    assert_eq!(project(10, 1000, 7, 3), [1560, 1800, 1000, 1000]);
    assert_eq!(project(10, 1000, 7, 4), [1560, 1800, 1000, 1080]);
}

#[test]
fn head_normalization_single_subtraction_and_wrapping_stride() {
    assert_eq!(project(5, 100, 5, 5), [100, 500, 100, 100]);
    assert_eq!(project(5, 100, 5, 6), [100, 500, 100, 180]);

    assert_eq!(project(5, 100, 10, 1), [500, 500, 100, 180]);

    let b = u64::MAX - 39;
    assert_eq!(project(4, b, 1, 1), [40, 120, b, b]);
}
