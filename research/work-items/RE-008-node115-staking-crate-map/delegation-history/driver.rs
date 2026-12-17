use node115_staking::{
    snapshot::{
        history::{HistoryRows, StakeHistory},
        membership::StakeRow,
    },
    *,
};
fn main() {
    let user = [1; 20];
    let owner = [2; 20];
    let now = JailingTime::new(719164, 100, 0);
    for tree in [false, true] {
        for mask in 0..32 {
            for clock in [0, 2008, 2009, 2010, 2210, u64::MAX] {
                for raw in [0, 1, 2, 255] {
                    let items = [9, 1809, 1810, 2011]
                        .into_iter()
                        .enumerate()
                        .filter(|(i, _)| mask & (1 << i) != 0)
                        .map(|(_, k)| (k, StakeRow::default()));
                    let h = StakeHistory {
                        anchor: 9,
                        rows: if tree {
                            HistoryRows::Tree(items.collect())
                        } else {
                            HistoryRows::Ring(items.collect())
                        },
                    };
                    let mut live = DelegationState {
                        native_token_exists: true,
                        current_epoch: Some(999),
                        ..Default::default()
                    };
                    if mask & 16 == 0 {
                        live.active_stakes.insert(
                            owner,
                            ActiveValidatorStake {
                                current_stake: 80,
                                epoch_min_stake: 70,
                            },
                        );
                    }
                    live.validators.insert(
                        owner,
                        ValidatorDelegationInfo {
                            registered_at: now,
                            profile_disabled: false,
                            delegations_disabled: false,
                        },
                    );
                    live.user_balances.insert(user, 100);
                    live.user_delegations.entry(user).or_default().insert(
                        owner,
                        UserDelegation {
                            amount: 80,
                            locked_until: now,
                        },
                    );
                    live.validator_total_delegated.insert(owner, 80);
                    live.validator_delegators.entry(owner).or_default().insert(
                        user,
                        EpochMinStake {
                            current: 80,
                            epoch_min: 40,
                            last_epoch: 9,
                        },
                    );
                    let before = live.clone();
                    let r = live.handle_token_delegate_at(
                        StakingChain::Testnet,
                        now,
                        user,
                        owner,
                        15,
                        raw,
                        Some((&h, clock)),
                    );
                    if r.is_err() {
                        assert_eq!(live, before);
                    }
                    assert_eq!(live.current_epoch, Some(999));
                    let row = live.validator_delegators[&owner][&user];
                    println!(
                        "{} {} {} {} {} {}",
                        r.err().map_or(0x1a2, DelegationError::native_tag),
                        row.current,
                        row.epoch_min,
                        row.last_epoch,
                        live.user_balances[&user],
                        live.active_stakes
                            .get(&owner)
                            .map_or(0, |a| a.current_stake)
                    );
                }
            }
        }
    }
}
