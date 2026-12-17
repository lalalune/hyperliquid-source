use node115_staking::*;
fn main() {
    let now = JailingTime::new(719164, 100, 0);
    let owner = [1; 20];
    for bits in 0..256 {
        let user = if bits & 128 == 0 { owner } else { [2; 20] };
        let mut live = DelegationState {
            current_epoch: (bits & 2 != 0).then_some(7),
            ..Default::default()
        };
        if bits & 1 != 0 {
            live.active_stakes.insert(
                owner,
                ActiveValidatorStake {
                    current_stake: 0,
                    epoch_min_stake: 0,
                },
            );
        }
        if bits & 4 != 0 {
            live.validators.insert(
                owner,
                ValidatorDelegationInfo {
                    profile_disabled: bits & 8 != 0,
                    delegations_disabled: bits & 16 != 0,
                    registered_at: now,
                },
            );
        }
        live.user_balances.insert(user, 10);
        if bits & 64 != 0 {
            live.pending_withdrawals.insert(user, 1);
        }
        let before = live.clone();
        let result = live.delegate_or_undelegate(
            StakingChain::Testnet,
            now,
            user,
            owner,
            10,
            DelegationMode::Delegate {
                no_lockup: bits & 32 != 0,
            },
        );
        if result.is_err() {
            assert_eq!(live, before);
        }
        let lock = live
            .user_delegations
            .get(&user)
            .map_or(0, |m| if m[&owner].locked_until == now { 1 } else { 2 });
        println!(
            "{} {} {} {}",
            result.err().map_or(0x1a2, DelegationError::native_tag),
            live.user_balances[&user],
            live.active_stakes
                .get(&owner)
                .map_or(0, |a| a.current_stake),
            lock
        );
    }
}
