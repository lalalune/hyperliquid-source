#[path = "../overlap.rs"]
mod overlap;
use overlap::reduce_into;

#[test]
fn in_place_high_half_reads_back_low_half_stores() {
    let mut memory: [u8; 32] = std::array::from_fn(|i| i as u8);
    reduce_into(&mut memory, 0, 0, None).unwrap();
    assert_eq!(
        memory,
        [
            31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 16, 17, 18, 19, 20, 21,
            22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
        ]
    );
}

#[test]
fn invalid_ranges_leave_all_bytes_untouched() {
    for (src, dst, flag) in [
        (1, 0, None),
        (0, 1, None),
        (0, 0, Some(29)),
        (0, 0, Some(usize::MAX)),
    ] {
        let mut memory = [0xa5; 32];
        assert_eq!(reduce_into(&mut memory, src, dst, flag), None);
        assert_eq!(memory, [0xa5; 32]);
    }
}
