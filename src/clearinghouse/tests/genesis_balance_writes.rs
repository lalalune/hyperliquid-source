//! RE-007 #3916, #115 user and existing-token genesis write loops.
use clearinghouse::spot_clearinghouse::SpotClearinghouse;

#[test]
fn empty_batches_do_not_create_staging_state() {
    let mut state = SpotClearinghouse::new();
    state.stage_genesis_balances(8, &[], &[]);
    assert!(state.token_to_genesis.is_empty());
    state.stage_genesis_balances(8, &[], &[(3, 0)]);
    let before = state.token_to_genesis.clone();
    state.stage_genesis_balances(8, &[], &[]);
    assert_eq!(state.token_to_genesis, before);
    assert_eq!(state.token_to_genesis[&8].existing_token_balances[&3], 0);
}

#[test]
fn repeated_keys_replace_in_order_including_zero() {
    let mut state = SpotClearinghouse::new();
    let a = [0; 20];
    let mut b = a;
    b[19] = 1;
    state.stage_genesis_balances(7, &[(a, u64::MAX), (b, 9), (a, 0)], &[(1, 4), (1, 5)]);
    let g = &state.token_to_genesis[&7];
    assert_eq!(g.user_balances.len(), 2);
    assert_eq!(g.user_balances[&a], 0);
    assert_eq!(g.user_balances[&b], 9);
    assert_eq!(g.existing_token_balances[&1], 5);
    state.stage_genesis_balances(7, &[(a, 0), (b, u64::MAX)], &[(1, 0)]);
    let g = &state.token_to_genesis[&7];
    assert_eq!(g.user_balances[&b], u64::MAX);
    assert_eq!(g.existing_token_balances[&1], 0);
}

#[test]
fn independent_maps_preserve_other_tokens_and_blacklist() {
    let mut state = SpotClearinghouse::new();
    state.stage_genesis_balances(2, &[([2; 20], 8)], &[]);
    state.stage_genesis_balances(3, &[], &[(2, 1)]);
    let previous = state.token_to_genesis[&3].clone();
    let blacklist = [5; 20];
    state
        .token_to_genesis
        .get_mut(&2)
        .unwrap()
        .blacklist_users
        .insert(blacklist);
    state.stage_genesis_balances(2, &[], &[(2, 9)]);
    let g = &state.token_to_genesis[&2];
    assert_eq!(g.user_balances[&[2; 20]], 8);
    assert_eq!(g.existing_token_balances[&2], 9);
    assert!(g.blacklist_users.contains(&blacklist));
    assert_eq!(state.token_to_genesis[&3], previous);
}
