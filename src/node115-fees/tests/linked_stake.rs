//! RE-004-i3913-b-stake. The fixtures exercise the #115 collector boundary.
use node115_assets::qtys::{OverflowKind, RecordingOverflowSink};
use node115_fees::selection::{
    FeeState, StakeRow, TierTables, select_state,
    stake::{StakeLink, level_for_user},
};
use std::cell::RefCell;

const USER: [u8; 20] = [0x11; 20];
const LINKED: [u8; 20] = [0x22; 20];

#[test]
fn linked_address_supplies_all_inputs_and_crosses_discount_boundary() {
    let calls = RefCell::new(Vec::new());
    let mut sink = RecordingOverflowSink::default();
    let table = TierTables {
        base: [0.5, -0.25, 0.25, 0.],
        vip: &[],
        mm: &[],
        stake: &[StakeRow {
            bps_of_max_supply_staked: 1250.,
            discount: 0.5,
        }],
    };
    for (free, expected, rate) in [
        (Some(5), 1250., 0.25),
        (Some(4), 625., 0.5),
        (None, 0., 0.5),
    ] {
        let level = level_for_user(
            USER,
            StakeLink::Linked(LINKED),
            1,
            Some(16),
            |a| {
                calls.borrow_mut().push((1, a));
                7
            },
            |a| {
                calls.borrow_mut().push((2, a));
                free
            },
            |a| {
                calls.borrow_mut().push((3, a));
                Ok::<_, ()>(&[2, 1, 4, 3])
            },
            &mut sink,
        );
        assert_eq!(calls.take(), [(1, LINKED), (2, LINKED), (3, LINKED)]);
        assert_eq!(level, expected);
        let state = select_state(
            &table,
            (0, 0),
            0,
            level,
            &FeeState::default_for(table.base),
            &mut sink,
        )
        .unwrap();
        assert_eq!(state.rates, [rate, -0.25, rate / 2., 0.]);
    }
    assert!(sink.events.is_empty());
}

#[test]
fn exclusion_missing_supply_and_zero_delegation_short_circuit() {
    for (link, supply, read) in [
        (StakeLink::Excluded, Some(1), false),
        (StakeLink::Own, None, false),
        (StakeLink::Own, Some(0), true),
    ] {
        let mut called = false;
        let level = level_for_user::<()>(
            USER,
            link,
            2,
            supply,
            |a| {
                assert_eq!(a, USER);
                called = true;
                0
            },
            |_| panic!("free lookup"),
            |_| panic!("collection"),
            &mut RecordingOverflowSink::default(),
        );
        assert_eq!((called, level), (read, 0.));
    }
}

#[test]
fn saturate_before_deduction_and_report_each_carry_even_with_zero_supply() {
    for (mode, supply, expected) in [(1, 0, 0.), (1, 8, 5000.), (2, 0, 4.0 / 1e17 * 10000.)] {
        let mut sink = RecordingOverflowSink::default();
        let level = level_for_user(
            USER,
            StakeLink::Own,
            mode,
            Some(supply),
            |_| 5,
            |_| Some(u64::MAX - 1),
            |_| Ok::<_, ()>(&[u64::MAX, 1, 0, 2]),
            &mut sink,
        );
        assert_eq!(level, expected);
        assert_eq!(sink.events, [OverflowKind::UnsignedAdd; 2]);
    }
}

#[test]
fn failed_collection_differs_from_empty_and_free_is_not_added() {
    for (products, expected) in [
        (Err(0xc5), 0.0),
        (Ok(&[][..]), 5000.),
        (Ok(&[1][..]), 5000.),
        (Ok(&[2][..]), 5000.),
        (Ok(&[6][..]), 0.),
        (Ok(&[7][..]), 0.),
    ] {
        let mut sink = RecordingOverflowSink::default();
        let level = level_for_user(
            USER,
            StakeLink::Own,
            0,
            Some(8),
            |_| 4,
            |_| Some(2),
            |_| products,
            &mut sink,
        );
        assert_eq!(level, expected);
        assert!(sink.events.is_empty());
    }
}
