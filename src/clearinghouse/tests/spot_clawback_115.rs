use clearinghouse::spot_clearinghouse::{
    reconcile_pro_rata_distribution, SpotClearinghouseError::DistributionInvariant,
    PRO_RATA_RATIO_MAX,
};

#[test]
fn skipped_clawback_reports_the_untrimmed_remainder() {
    let user = [7; 20];
    // Both integer targets round upwards on conversion to binary64.
    for (target, excess) in [((1u64 << 54) - 1, 1), ((1u64 << 60) - 37, 37)] {
        for fraction in [
            -f64::MIN_POSITIVE,
            PRO_RATA_RATIO_MAX.next_up(),
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -0.0,
            0.0,
        ] {
            assert_eq!(
                reconcile_pro_rata_distribution(vec![(user, 1)], target, 0, fraction),
                Err(DistributionInvariant(format!(
                    "could not distribute remainder={excess} to match exactly"
                ))),
                "fraction={fraction}"
            );
        }
        for fraction in [0.01, PRO_RATA_RATIO_MAX] {
            assert_eq!(
                reconcile_pro_rata_distribution(vec![(user, 1)], target, 0, fraction),
                Ok(vec![(user, target)])
            );
        }
    }
}

#[test]
fn fraction_is_unused_without_an_excess() {
    let user = [9; 20];
    for target in [1u64 << 54, (1u64 << 54) + 1] {
        assert_eq!(
            reconcile_pro_rata_distribution(vec![(user, 1)], target, 0, f64::NAN),
            Ok(vec![(user, target)])
        );
    }
}
