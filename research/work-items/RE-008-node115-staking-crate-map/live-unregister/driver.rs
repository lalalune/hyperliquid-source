use node115_staking::{
    snapshot::{
        history::{HistoryRows, StakeHistory},
        membership::StakeRow,
    },
    *,
};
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
    for mask in 0..64 {
        for total in [None, Some(0), Some(1), Some(1 << 63), Some(u64::MAX)] {
            for tail in [0, 1, u64::MAX] {
                let mut state = ValidatorLifecycleState::default();
                let mut live = DelegationState::default();
                let mut h = StakeHistory {
                    anchor: 0,
                    rows: if mask & 32 == 0 {
                        HistoryRows::Ring(Default::default())
                    } else {
                        HistoryRows::Tree(Default::default())
                    },
                };
                if mask & 1 != 0 {
                    state.validators.insert(
                        OWNER,
                        RegisteredValidator {
                            profile: profile(),
                            registered_at: NOW,
                            last_signer_or_ip_change: NOW,
                            total_delegated: if mask & 2 != 0 { 99 } else { 0 },
                        },
                    );
                }
                if mask & 4 != 0 {
                    live.active_stakes.insert(
                        OWNER,
                        ActiveValidatorStake {
                            epoch_min_stake: 123,
                            current_stake: 456,
                        },
                    );
                }
                if mask & 8 != 0 {
                    live.validators.insert(
                        OWNER,
                        ValidatorDelegationInfo {
                            profile_disabled: false,
                            delegations_disabled: false,
                            registered_at: NOW,
                        },
                    );
                }
                if mask & 16 != 0 {
                    state.missing_time_rows.insert(OWNER);
                }
                if let Some(t) = total {
                    live.validator_total_delegated.insert(OWNER, t);
                }
                live.validator_delegators.entry(OWNER).or_default();
                live.validator_total_delegated.insert(SIGNER, 55);
                if tail != 0 {
                    let row = StakeRow::default();
                    match &mut h.rows {
                        HistoryRows::Ring(r) => r.push_back((tail, row)),
                        HistoryRows::Tree(t) => {
                            t.insert(tail, row);
                        }
                    }
                }
                let before = (state.clone(), live.clone());
                let tag = state
                    .unregister_live(OWNER, &mut live, &h)
                    .map_or_else(|e| e.native_tag(), |_| 0x1a2);
                assert_eq!(
                    live.validator_total_delegated,
                    before.1.validator_total_delegated
                );
                assert_eq!(live.validator_delegators, before.1.validator_delegators);
                if tag != 0x1a2 {
                    assert_eq!((&state, &live), (&before.0, &before.1));
                }
                println!(
                    "{} {} {} {} {} {} {} {}",
                    tag,
                    state.validators.contains_key(&OWNER) as u8,
                    live.active_stakes.contains_key(&OWNER) as u8,
                    live.validators.contains_key(&OWNER) as u8,
                    state.missing_time_rows.contains(&OWNER) as u8,
                    state.jailed_signers.contains(&SIGNER) as u8,
                    (state.retired_signer_owners.get(&SIGNER) == Some(&OWNER)) as u8,
                    state
                        .retired_signer_rounds
                        .get(&SIGNER)
                        .copied()
                        .unwrap_or(42)
                );
            }
        }
    }
}
