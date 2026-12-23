use node115_exchange_freeze_prelude::{inline_step, Selection::*, ZeroDivisor::*};

#[test]
fn unrequested_back_edges_and_remainder_exit() {
    let prepare = Ok(Prepare {
        requested: false,
        freeze_equal: false,
    });
    for h in [1_000, u32::MAX as u64, 1 << 32, u64::MAX] {
        assert_eq!(inline_step(0, 0, h, 0, h), prepare);
        assert_eq!(inline_step(0, 0, h, 0, h - 1), Ok(SkipContinuation));
    }
    // Truncating the divisor to 32 bits would make this a hit.
    assert_eq!(inline_step(0, 0, 1, 0, (1 << 32) + 1), Ok(SkipContinuation));
}

#[test]
fn zero_only_matters_when_the_division_is_reached() {
    assert_eq!(inline_step(0, 0, u32::MAX as u64, 0, 0), Err(Div32));
    assert_eq!(inline_step(0, 0, 1 << 32, 0, 0), Err(Div64));
    assert_eq!(inline_step(2, 1, 10_000, 0, 0), Ok(SentinelHandoff));
    assert_eq!(inline_step(2, 1, 10_001, 0, 0), Ok(PastTargetBoundary));
    for (h, tag) in [(10_000, 0), (10_001, 1)] {
        assert_eq!(
            inline_step(0, tag, h, h, 0),
            Ok(Prepare {
                requested: true,
                freeze_equal: tag == 1
            })
        );
    }
}
