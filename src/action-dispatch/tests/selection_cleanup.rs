//! Root tests on the #115 rejection edges, RE-010 selection-cleanup.
use action_dispatch::{
    checks::{AdmissionKey, DexState, TradingState, FROZEN_TOKEN},
    router::ROUTER_ARMS,
    selection::{ActionView, SelectorState},
};
use std::collections::BTreeSet;

const ROOT_TEST: &[usize] = &[
    2, 3, 4, 7, 10, 12, 13, 14, 29, 32, 35, 36, 37, 38, 39, 40, 42, 43, 44, 48, 51, 52, 57, 59, 62,
    68, 69, 71, 75, 79, 81, 82, 88, 89, 90, 91,
];

fn header(arm: usize) -> [u8; 192] {
    let mut data = [0; 192];
    data[..8].copy_from_slice(&ROUTER_ARMS[arm].canonical_tag.to_le_bytes());
    data
}

#[test]
fn selection_ownership_by_handler() {
    let mut state = TradingState::default();
    state.dexes.push(DexState {
        market_count: 1,
        ..Default::default()
    });
    state.spot.frozen.push(None);
    let mut selector = SelectorState {
        deposit_token: Some(0),
        ..Default::default()
    };
    selector.token_names.insert(Vec::new(), 0);
    let nested = header(79);
    let inner = ActionView::inline(&nested);
    for arm in 0..92 {
        let mut data = header(arm);
        let stride = match arm {
            2 => 80,
            3 => 16,
            4 => 20,
            14 => 56,
            _ => 0,
        };
        if stride != 0 {
            data[24] = 1;
        }
        let mut action = ActionView::inline(&data);
        action.rows = &[0; 80][..stride];
        action.inner = (arm == 52).then_some(&inner);
        let keys = selector
            .select(&action, &state, |_, _| unreachable!())
            .unwrap();
        assert_eq!(!keys.is_empty(), ROOT_TEST.contains(&arm), "arm {arm}");
        // The two transfer wrappers use different selectors for these empty names.
        match arm {
            29 => assert_eq!(keys, BTreeSet::from([AdmissionKey::Token(0)])),
            82 => assert_eq!(keys, BTreeSet::from([AdmissionKey::Dex(0)])),
            _ => {}
        }
        state
            .check([0; 20], keys, action.reducing().unwrap())
            .unwrap();
    }
}

#[test]
fn failed_first_check_does_not_commit_a_class() {
    let user = [9; 20];
    let mut selector = SelectorState::default();
    selector.outcomes.insert((0, 0), 0);
    selector.token_outcomes.insert(0, (0, 0));
    let mut state = TradingState::default();
    state.users.insert(user, None);
    state.spot.classified.insert(0);
    for count in [0usize, 1, 11, 12, 2048, 10_000] {
        let mut data = header(3);
        data[24..32].copy_from_slice(&count.to_le_bytes());
        let mut rows = vec![0; count * 16];
        for (i, row) in rows.chunks_exact_mut(16).enumerate() {
            let asset = if i == 0 {
                100_000_000
            } else {
                10_000 + i as u32
            };
            row[8..12].copy_from_slice(&asset.to_le_bytes());
        }
        let mut action = ActionView::inline(&data);
        action.rows = &rows;
        state.spot.pairs = (0..count).map(|i| [i, i]).collect();
        state.spot.frozen = vec![None; count];
        if count > 0 {
            state.spot.frozen[count - 1] = Some(BTreeSet::from([user]));
        }
        let keys = selector
            .select(&action, &state, |_, _| unreachable!())
            .unwrap();
        assert_eq!(keys.len(), count);
        assert_eq!(
            state.check(user, keys, true),
            if count == 0 {
                Ok(())
            } else {
                Err(FROZEN_TOKEN)
            }
        );
        assert_eq!(state.users[&user], None);
    }
}
