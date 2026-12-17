use node115_fees::credit::compute_fill_fee_triple;

#[test]
fn base_compares_integer_even_when_unit_scale_rounds_up() {
    // The cap rounds up by four in binary64. Only the scaled lanes bypass the rate.
    let cap = 184_467_440_737_095_516;
    for n in [cap - 1, cap] {
        assert_eq!(
            compute_fill_fee_triple(n, 0.25, true, true, Some(1.0)),
            (18_446_744_073_709, 4_611_686_018_427, 18_446_744_073_709)
        );
    }
    assert_eq!(
        compute_fill_fee_triple(cap + 1, 0.0, false, false, None),
        (18_446_744_073_709, 18_446_744_073_709, 0)
    );
}

#[test]
fn bypass_divides_original_integer_before_next_ten_thousand() {
    let n = 184_467_440_737_099_999;
    assert_eq!(
        compute_fill_fee_triple(n, 0.0, false, false, None),
        (18_446_744_073_710, 18_446_744_073_709, 0)
    );
}
