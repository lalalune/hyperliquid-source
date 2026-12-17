use core::num::NonZeroU8;
use node115_margin_row::{
    first_selected_row, post_doubling_point, second_selected_row, Observation,
};

#[test]
fn first_selected_row_exact_boundary_and_underflow() {
    let b1 = NonZeroU8::new(1).unwrap();
    let bmax = NonZeroU8::new(u8::MAX).unwrap();
    // Exact zero margin at quotient == c
    assert_eq!(first_selected_row(100, b1, 50), Observation::Normal(0));
    assert_eq!(
        first_selected_row(100, b1, 51),
        Observation::SubtractionDiagnosticBoundary
    );
    // Odd n rounds down in n / (2 * b)
    assert_eq!(first_selected_row(101, b1, 50), Observation::Normal(0));
    assert_eq!(
        first_selected_row(u64::MAX, bmax, 0),
        Observation::Normal(u64::MAX / 510)
    );
    assert_eq!(
        first_selected_row(u64::MAX, b1, u64::MAX),
        Observation::SubtractionDiagnosticBoundary
    );
}

#[test]
fn second_selected_row_doubling_threshold_exact_bit63() {
    let b1 = NonZeroU8::new(1).unwrap();
    // Just below 1<<63 succeeds
    let hi = (1u64 << 63) - 1;
    assert_eq!(
        second_selected_row(hi, b1, 0),
        Observation::Normal((hi * 2) / 6)
    );
    // At and above 1<<63 hits DoublingDiagnosticBoundary even before subtraction
    assert_eq!(
        second_selected_row(1u64 << 63, b1, 0),
        Observation::DoublingDiagnosticBoundary
    );
    assert_eq!(
        second_selected_row(u64::MAX, NonZeroU8::new(255).unwrap(), u64::MAX),
        Observation::DoublingDiagnosticBoundary
    );
}

#[test]
fn second_selected_row_saturating_product_and_underflow() {
    let b10 = NonZeroU8::new(10).unwrap();
    // 2*n = 2000, 4*b*c = 40*50 = 2000 -> numerator = 0 -> Normal(0)
    assert_eq!(second_selected_row(1000, b10, 50), Observation::Normal(0));
    // 4*b*c = 2040 > 2000 -> SubtractionDiagnosticBoundary
    assert_eq!(
        second_selected_row(1000, b10, 51),
        Observation::SubtractionDiagnosticBoundary
    );
    // Saturating product u64::MAX > 2*n (which is <= u64::MAX - 1) -> SubtractionDiagnosticBoundary
    assert_eq!(
        second_selected_row((1u64 << 63) - 1, b10, u64::MAX),
        Observation::SubtractionDiagnosticBoundary
    );
}

#[test]
fn post_doubling_point_uses_u64_max_numerator_base() {
    let b1 = NonZeroU8::new(1).unwrap();
    let bmax = NonZeroU8::new(u8::MAX).unwrap();
    assert_eq!(post_doubling_point(b1, 0), Observation::Normal(u64::MAX / 6));
    assert_eq!(
        post_doubling_point(bmax, 0),
        Observation::Normal(u64::MAX / (6 * 255))
    );
    // When 4*b*c saturates to u64::MAX, u64::MAX - u64::MAX == 0 -> Normal(0)
    assert_eq!(post_doubling_point(b1, u64::MAX), Observation::Normal(0));
}
