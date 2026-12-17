use node115_child_reserve_fold::*;

#[test]
fn first_overflow_decides_visible_stores() {
    let original = ParentAccounting {
        gas_188: u64::MAX - 1,
        reserve: FrameWords {
            word_190: 0,
            word_198: i64::MIN,
        },
        refund_1a0: i64::MIN,
    };
    let mut parent = original;
    let mut child = ChildAccounting {
        gas_50: 2,
        reserve: CallResultWords {
            word_58: 7,
            word_60: -1,
            raw_status_70: 4,
        },
        refund_68: -1,
    };
    assert_eq!(settle(&mut parent, child), Err(SettlementExit::GasOverflow));
    assert_eq!(parent, original);

    child.gas_50 = 1;
    assert_eq!(
        settle(&mut parent, child),
        Err(SettlementExit::RefundOverflow)
    );
    assert_eq!(parent.gas_188, u64::MAX);
    assert_eq!(parent.reserve.word_190, 7);
    assert_eq!(parent.reserve.word_198, i64::MIN);
    assert_eq!(parent.refund_1a0, i64::MIN);

    parent = original;
    child.reserve.raw_status_70 = 21;
    assert_eq!(settle(&mut parent, child), Ok(()));
    assert_eq!(parent.gas_188, u64::MAX);
    assert_eq!(parent.reserve.word_190, 6);
    assert_eq!(parent.refund_1a0, i64::MIN);
}
