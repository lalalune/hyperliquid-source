//! RE-010. Table priority and check 2 at 0x2c206b0.
use action_dispatch::{
    checks::{AdmissionKey, Market, TradingState},
    spot_classes::{pair_class, token_class, TokenClass},
};
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn fixed_set_and_missing_mapping_short_circuit() {
    let fixed = BTreeSet::from([0, 7, usize::MAX]);
    for i in fixed.iter().copied() {
        assert_eq!(
            token_class(i, &fixed, |_| panic!("mapped"), |_| panic!("record")) as u8,
            1
        );
    }
    assert_eq!(
        token_class(
            9,
            &fixed,
            |key| {
                assert_eq!(*key, 9);
                None
            },
            |_| panic!("record")
        ) as u8,
        0
    );
}

#[test]
fn record_lookup_uses_the_mapped_index_and_first_token() {
    let fixed = BTreeSet::new();
    let map = BTreeMap::from([(8, 7), (9, 8)]);
    let records = BTreeSet::from([8, 9]);
    let classify = |i| {
        token_class(
            i,
            &fixed,
            |key| map.get(key).copied(),
            |id| records.contains(id),
        )
    };
    let pairs = [[8, 9, 0, 0], [9, 8, 0, 0], [7, 9, 8, 9]];
    assert_eq!(pair_class(&pairs, 0, classify), TokenClass::Classified);
    assert_eq!(pair_class(&pairs, 1, classify) as u8, 2);
    assert_eq!(pair_class(&pairs, 2, classify), TokenClass::Unclassified);
    assert!(std::panic::catch_unwind(|| pair_class(&pairs, 3, classify)).is_err());
}

#[test]
fn class_check_collapses_both_nonzero_values() {
    let user = [9; 20];
    for class in [
        TokenClass::Unclassified,
        TokenClass::Classified,
        TokenClass::Indexed,
    ] {
        for key in [
            AdmissionKey::Token(3),
            AdmissionKey::Market(Market::Spot(0)),
        ] {
            let mut state = TradingState::default();
            state.users.insert(user, None);
            state.spot.pairs.push([3, 4]);
            if class.is_classified() {
                state.spot.classified.insert(3);
            }
            state.check_class(user, [key].into(), false).unwrap();
            assert_eq!(state.users[&user], (class as u8 != 0).then_some(true));
        }
    }
}
