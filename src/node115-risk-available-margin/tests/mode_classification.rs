use probe::am::{cross_summary, initial_shortfall, L1Map, Oracle, Row, UserState};
use probe::margin_resolver::{CustomTables, Store};
use probe::margin_user_state::MarginRequirement;
use probe::position_summary::Position;
use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU8};

#[test]
fn non_isolated_nonzero_mode_does_not_panic_in_margin_deficits() {
    let o = Oracle {
        rows: vec![Row {
            w: [0; 4],
            px: 10,
            z: [0; 7],
        }],
    };
    let st = Store {
        prefix: [0; 6],
        custom: CustomTables::Tree(BTreeMap::new()),
        unknown: 0,
        default_metadata: 0,
    };
    let cap = NonZeroU8::new(10).unwrap();
    let p = Position {
        mode: 2,
        leverage: NonZeroU32::new(4).unwrap(),
        balance: 0,
        size: -8,
        unknown: [0; 4],
        table_id: 0,
    };
    let s = UserState {
        positions: L1Map::Large(BTreeMap::from([(0, p)])),
        other: [0; 5],
        balance: 0,
    };

    // summary() and initial_shortfall() treat mode != 1 as Cross (-80 notional, 20 req => -100).
    assert_eq!(initial_shortfall(&s, &o), 100);
    // cross_summary and margin_deficits must agree instead of skipping mode == 2 / panicking at unreachable!().
    let c = cross_summary(&s, false, MarginRequirement::Initial, cap, &o, &st);
    assert_eq!((c.account_value, c.margin_used), (-80, 20));
    let deficits = s.margin_deficits(&[7; 20], MarginRequirement::Initial, cap, &o, &st);
    assert_eq!(deficits.len(), 1);
    assert_eq!((deficits[0].asset, deficits[0].value), (None, -100));
}
