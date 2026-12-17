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

/// 0x2c208b3 merges contributions before any account exemption or lookup.
#[test]
fn mixed_keys_precede_exemptions_and_user_errors() {
    use action_dispatch::checks::{INCOMPATIBLE_ASSETS, MISSING_USER};

    let mut special = [0; 20];
    special[0] = 0x20;
    for user in [[0; 20], special, [9; 20]] {
        let mut state = TradingState::default();
        let mixed = [AdmissionKey::Outcome, AdmissionKey::Explicit(true)];
        assert_eq!(
            state.check_class(user, mixed.into(), false),
            Err(INCOMPATIBLE_ASSETS)
        );
        let single = [AdmissionKey::Explicit(true)];
        let expected = if user == [9; 20] {
            Err(MISSING_USER)
        } else {
            Ok(())
        };
        assert_eq!(state.check_class(user, single.into(), false), expected);
        assert!(state.users.is_empty());
    }
}

/// 0x2c2098f reads the optional class. Only a value of 2 permits a write.
#[test]
fn first_class_is_sticky_and_unclassified_keys_skip_the_user() {
    use action_dispatch::checks::INCOMPATIBLE_USER;

    let user = [9; 20];
    for old in [None, Some(false), Some(true)] {
        for next in [false, true] {
            let mut state = TradingState::default();
            let ignored = [AdmissionKey::Token(7)];
            state.check_class(user, ignored.into(), false).unwrap();
            assert!(state.users.is_empty());
            state.users.insert(user, old);
            let keys = [AdmissionKey::Token(7), AdmissionKey::Explicit(!next)];
            let result = state.check_class(user, keys.into(), false);
            if old.is_some_and(|v| v != next) {
                assert_eq!(result, Err(INCOMPATIBLE_USER));
            } else {
                result.unwrap();
            }
            assert_eq!(state.users[&user], old.or(Some(next)));
        }
    }
}
