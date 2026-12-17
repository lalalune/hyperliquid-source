#[path = "../src/elapsed.rs"]
mod elapsed;
use elapsed::elapsed_seconds;
use node115_timespec_difference::Timestamp;

#[test]
fn elapsed_seconds_rounds_after_borrow_and_clamps_reverse() {
    let earlier = Timestamp::new(-1, 999_999_999).unwrap();
    let later = Timestamp::new(0, 0).unwrap();
    assert_eq!(
        elapsed_seconds(later, earlier).to_bits(),
        1e-9_f64.to_bits()
    );
    assert_eq!(elapsed_seconds(earlier, later).to_bits(), 0);
    assert_eq!(elapsed_seconds(later, later).to_bits(), 0);

    // Integer conversion ties down to 2^53 before adding the fraction.
    let large = Timestamp::new((1 << 53) + 1, 999_999_999).unwrap();
    assert_eq!(elapsed_seconds(large, later), 9_007_199_254_740_992.0);
    let min = Timestamp::new(i64::MIN, 0).unwrap();
    let max = Timestamp::new(i64::MAX, 999_999_999).unwrap();
    assert_eq!(elapsed_seconds(max, min), 18_446_744_073_709_551_616.0);
}
