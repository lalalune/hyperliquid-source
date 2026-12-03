use node115_base::posix_recurrence::{LocalOffset, RecurringOffset, RuleDay, Transition};

fn recurring_est() -> RecurringOffset {
    let sunday = |month, week| Transition {
        day: RuleDay::MonthWeekday {
            month,
            week,
            weekday: 0,
        },
        seconds: 7_200,
    };
    RecurringOffset::new(-18_000, -14_400, sunday(3, 2), sunday(11, 1)).unwrap()
}

#[test]
fn utc_switches_at_the_absolutized_transition() {
    let zone = recurring_est();
    assert_eq!(zone.offset_at_utc(1_710_053_999), Some(-18_000));
    assert_eq!(zone.offset_at_utc(1_710_054_000), Some(-14_400));
}

#[test]
fn local_gap_and_fold_retain_exact_native_endpoints() {
    let zone = recurring_est();
    assert_eq!(
        zone.offset_at_local(1_710_036_000),
        Some(LocalOffset::Unique(-18_000))
    );
    assert_eq!(zone.offset_at_local(1_710_036_001), Some(LocalOffset::Gap));
    assert_eq!(
        zone.offset_at_local(1_710_039_600),
        Some(LocalOffset::Unique(-14_400))
    );
    for folded in [1_730_595_600, 1_730_599_200] {
        assert_eq!(
            zone.offset_at_local(folded),
            Some(LocalOffset::Fold {
                lower: -18_000,
                higher: -14_400
            })
        );
    }
    assert_eq!(
        zone.offset_at_local(1_730_599_201),
        Some(LocalOffset::Unique(-18_000))
    );
}

#[test]
fn a_signed_and_extended_julian_rule_spills_across_utc_years() {
    let start = Transition {
        day: RuleDay::JulianSkippingLeap(60),
        seconds: -7_200,
    };
    let end = Transition {
        day: RuleDay::JulianSkippingLeap(365),
        seconds: 93_600,
    };
    let zone = RecurringOffset::new(-18_000, -14_400, start, end).unwrap();
    assert_eq!(zone.offset_at_utc(1_704_088_799), Some(-14_400));
    assert_eq!(zone.offset_at_utc(1_704_088_800), Some(-18_000));
    assert_eq!(zone.offset_at_utc(i64::MAX), None);
    assert!(RecurringOffset::new(86_400, 0, start, end).is_none());
    let far = Transition {
        day: RuleDay::JulianZeroBased(365),
        seconds: -604_800,
    };
    assert!(RecurringOffset::new(0, 0, far, end).is_none());
}
