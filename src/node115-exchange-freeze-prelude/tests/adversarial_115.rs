use core::num::NonZeroU64;
use node115_exchange_freeze_prelude::{basic, secondary, Selection};

#[test]
fn non_multiple_past_target_preempts_sentinel_outer_tag() {
    // height = 10_001 (!fixed), freeze_tag = 1, target < height -> PastTargetBoundary even if outer_tag == 2
    assert_eq!(basic(2, 1, 10_001, 10_000), Selection::PastTargetBoundary);
    // height = 10_000 (fixed), outer_tag == 2 -> SentinelHandoff preempts past target!
    assert_eq!(basic(2, 1, 10_000, 9_999), Selection::SentinelHandoff);
    // height = 0 (0 % 10_000 == 0 -> fixed), outer_tag == 2 -> SentinelHandoff
    assert_eq!(basic(2, 1, 0, 0), Selection::SentinelHandoff);
}

#[test]
fn freeze_tag_other_than_one_never_triggers_past_or_freeze_equal() {
    for tag in [0u32, 2, 3, u32::MAX] {
        assert_eq!(basic(0, tag, 10_001, 0), Selection::SkipContinuation);
        assert_eq!(
            basic(0, tag, 10_000, 10_000),
            Selection::Prepare {
                requested: true,
                freeze_equal: false,
            }
        );
    }
}

#[test]
fn freeze_equal_and_fixed_flags_combine_accurately() {
    // Only freeze_equal
    assert_eq!(
        basic(0, 1, 123, 123),
        Selection::Prepare {
            requested: true,
            freeze_equal: true,
        }
    );
    // Both fixed and freeze_equal
    assert_eq!(
        basic(0, 1, 20_000, 20_000),
        Selection::Prepare {
            requested: true,
            freeze_equal: true,
        }
    );
    // target > height with freeze_tag == 1 is not past and not equal
    assert_eq!(basic(0, 1, 123, 124), Selection::SkipContinuation);
    // Past target at fixed height with outer_tag != 2 still yields PastTargetBoundary
    assert_eq!(basic(0, 1, 10_000, 9_999), Selection::PastTargetBoundary);
}

#[test]
fn secondary_cadence_triggers_unrequested_prepare_and_handles_u64_max() {
    let c7 = NonZeroU64::new(7).unwrap();
    assert_eq!(
        secondary(0, 0, 14, 0, c7),
        Selection::Prepare {
            requested: false,
            freeze_equal: false,
        }
    );
    assert_eq!(secondary(0, 0, 15, 0, c7), Selection::SkipContinuation);
    let cmax = NonZeroU64::new(u64::MAX).unwrap();
    assert_eq!(
        secondary(0, 0, u64::MAX, 0, cmax),
        Selection::Prepare {
            requested: false,
            freeze_equal: false,
        }
    );
    assert_eq!(secondary(0, 0, u64::MAX - 1, 0, cmax), Selection::SkipContinuation);
}
