use node115_staking::*;
const OWNER: [u8; 20] = [1; 20];
const SIGNER: [u8; 20] = [2; 20];
const NOW: JailingTime = JailingTime::new(719164, 100, 0);
fn profile() -> ValidatorProfileInput {
    ValidatorProfileInput {
        signer: SIGNER,
        node_ip: [8, 8, 8, 8],
        name: "val".into(),
        description: "test".into(),
        commission_bps: 0,
        disable_delegations: false,
    }
}
fn main() {
    for mask in 0..128 {
        for amount in [
            0,
            1,
            99,
            100,
            101,
            MAX_INITIAL_WEI,
            MAX_INITIAL_WEI + 1,
            u64::MAX,
        ] {
            for pending in [0, 1, 2, 102] {
                let mut state = ValidatorLifecycleState {
                    permissionless: true,
                    ..Default::default()
                };
                let mut live = DelegationState {
                    native_token_exists: mask & 1 != 0,
                    self_delegation_requirement: if mask & 2 != 0 { 100 } else { 0 },
                    current_epoch: (mask & 4 != 0).then_some(7),
                    ..Default::default()
                };
                let mut input = profile();
                input.disable_delegations = mask & 8 != 0;
                let balance = if mask & 16 != 0 { u64::MAX } else { 101 };
                live.user_balances.insert(OWNER, balance);
                live.pending_withdrawals.insert(OWNER, pending);
                if mask & 32 != 0 {
                    live.active_stakes.insert(
                        OWNER,
                        ActiveValidatorStake {
                            epoch_min_stake: 5,
                            current_stake: 6,
                        },
                    );
                }
                let before = (state.clone(), live.clone());
                let tag = state
                    .register_live(
                        &mut live,
                        StakingChain::Testnet,
                        NOW,
                        OWNER,
                        input,
                        amount,
                        mask & 64 != 0,
                    )
                    .map_or_else(|e| e, |_| 0x1a2);
                if !state.validators.contains_key(&OWNER) {
                    assert_eq!((&state, &live), (&before.0, &before.1));
                }
                let active = live.active_stakes.get(&OWNER);
                println!(
                    "{} {} {} {} {} {} {} {} {} {}",
                    tag,
                    state.validators.contains_key(&OWNER) as u8,
                    live.validators.contains_key(&OWNER) as u8,
                    state.jailed_signers.contains(&SIGNER) as u8,
                    active.map_or(42, |v| v.current_stake),
                    active.map_or(42, |v| v.epoch_min_stake),
                    live.user_balances[&OWNER],
                    live.validator_total_delegated
                        .get(&OWNER)
                        .copied()
                        .unwrap_or(0),
                    live.user_total_delegated(&OWNER),
                    state
                        .validators
                        .get(&OWNER)
                        .map_or(0, |v| v.total_delegated)
                );
            }
        }
    }
}
