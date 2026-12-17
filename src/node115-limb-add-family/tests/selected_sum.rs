#[path = "../selected_sum.rs"]
mod selected_sum;
use selected_sum::meets_selected_sum;

#[test]
fn overflow_saturates_only_the_comparison() {
    let max = [u64::MAX; 4];
    let mut below = max;
    below[0] -= 1;
    for (candidate, taken) in [(below, false), (max, true)] {
        let mut scratch = max;
        assert_eq!(
            meets_selected_sum(&mut scratch, 1 << 127, [1, 0, 0, 0], [0; 4], candidate),
            taken
        );
        assert_eq!(scratch, [0; 4]);
    }
}

#[test]
fn borrow_propagates_through_equal_upper_limbs() {
    let mut scratch = [u64::MAX, 0, 0, 0];
    assert!(!meets_selected_sum(
        &mut scratch,
        0,
        [0; 4],
        [1, 0, 0, 0],
        [u64::MAX, 0, 0, 0]
    ));
    assert_eq!(scratch, [0, 1, 0, 0]);
}
