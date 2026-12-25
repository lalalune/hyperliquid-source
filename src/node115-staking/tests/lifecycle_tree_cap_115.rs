//! Differential traces of the #115 lifecycle FDE at 0x3c3d480. The three native trees
//! are projected onto the live Rust maps. Their physical splits are checked in emulate.py.
use node115_staking::{
    ActiveValidatorStake, Address, DelegationState, JailingTime, RegisteredValidator, StakingChain,
    ValidatorDelegationInfo, ValidatorLifecycleState, ValidatorProfileInput,
    snapshot::{
        history::{HistoryRows, StakeHistory},
        membership::StakeRow,
    },
};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-008-i3928-pair23-A-staking-behavior/vectors.tsv");
const NOW: JailingTime = JailingTime::new(739_000, 43_200, 500);
const OLD: JailingTime = JailingTime::new(738_000, 100, 0);
const EPOCH: JailingTime = JailingTime::new(719_163, 0, 0);

fn id(prefix: u8, n: u16) -> Address {
    let mut key = [prefix; 20];
    key[18..].copy_from_slice(&n.to_be_bytes());
    key
}

fn profile(n: u16, ip_index: u16, commission_bps: u64, new: bool) -> ValidatorProfileInput {
    let [hi, lo] = ip_index.to_be_bytes();
    ValidatorProfileInput {
        signer: id(0xb1, n),
        node_ip: [8, 8, hi, lo],
        commission_bps,
        disable_delegations: false,
        name: if new { "newval" } else { "val" }.into(),
        description: if new { "new validator" } else { "desc" }.into(),
    }
}

fn registered(profile: ValidatorProfileInput, registered_at: JailingTime) -> RegisteredValidator {
    RegisteredValidator {
        profile,
        registered_at,
        last_signer_or_ip_change: EPOCH,
        total_delegated: 0,
    }
}

fn runtime(registered_at: JailingTime) -> ValidatorDelegationInfo {
    ValidatorDelegationInfo {
        profile_disabled: false,
        delegations_disabled: false,
        registered_at,
    }
}

#[test]
fn register_and_unregister_in_populated_trees() {
    let mut cases = std::collections::BTreeSet::new();
    let history = StakeHistory {
        anchor: 0,
        rows: HistoryRows::Ring([(5, StakeRow::default()), (9, StakeRow::default())].into()),
    };
    for row in VECTORS.lines().skip(1) {
        let f = row.split('\t').collect::<Vec<_>>();
        assert_eq!(f.len(), 20);
        let case = f[0];
        assert!(cases.insert(case));
        let number = |column: usize| f[column].parse::<u16>().unwrap();
        let actor = number(5);
        let owner = id(0x51, actor);
        let signer = id(0xb1, actor);
        let total = f[8].parse::<u64>().unwrap();
        let mut state = ValidatorLifecycleState {
            permissionless: true,
            ..Default::default()
        };
        state.set_profile_cooldowns(300.0, 300.0);
        let mut live = DelegationState::default();
        for i in 1..=number(2) {
            state
                .validators
                .insert(id(0x51, i), registered(profile(i, i, 100, false), OLD));
        }
        for i in 1..=number(3) {
            live.active_stakes.insert(
                id(0x51, i),
                ActiveValidatorStake {
                    epoch_min_stake: u64::from(i),
                    current_stake: 2 * u64::from(i),
                },
            );
        }
        for i in 1..=number(4) {
            live.validators.insert(id(0x51, i), runtime(OLD));
        }
        if total != 0 {
            live.validator_total_delegated.insert(owner, total);
        }

        let mut expected = state.clone();
        let mut expected_live = live.clone();
        let input = profile(actor, number(7), f[6].parse().unwrap(), true);
        let result = match f[1] {
            "register" => state.register_validator_live(
                &mut live,
                StakingChain::Testnet,
                NOW,
                owner,
                input.clone(),
                0,
                true,
            ),
            "unregister" => state.unregister_live(owner, &mut live, &history),
            _ => panic!("unknown arm in {case}"),
        };
        assert_eq!(
            result.map_or_else(|e| e.native_tag(), |()| 0x1a2),
            u16::from_str_radix(f[9].strip_prefix("0x").unwrap(), 16).unwrap(),
            "{case} tag"
        );
        match f[10] {
            "registered" => {
                expected.validators.insert(owner, registered(input, NOW));
                expected_live.active_stakes.insert(
                    owner,
                    ActiveValidatorStake {
                        epoch_min_stake: 0,
                        current_stake: 0,
                    },
                );
                expected_live.validators.insert(owner, runtime(NOW));
            }
            "removed" => {
                expected.validators.remove(&owner);
                expected_live.active_stakes.remove(&owner);
                expected_live.validators.remove(&owner);
                expected.jailed_signers.insert(signer);
                expected.retired_signers.insert(signer);
                expected.retired_signer_owners.insert(signer, owner);
                expected
                    .retired_signer_rounds
                    .insert(signer, f[11].parse().unwrap());
            }
            "unchanged" => {}
            _ => panic!("unknown delta in {case}"),
        }
        assert_eq!(
            state.validators.len(),
            usize::from(number(12)),
            "{case} profiles"
        );
        assert_eq!(
            live.active_stakes.len(),
            usize::from(number(13)),
            "{case} active"
        );
        assert_eq!(
            live.validators.len(),
            usize::from(number(14)),
            "{case} times"
        );
        assert!(state == expected, "{case} lifecycle poststate");
        assert!(live == expected_live, "{case} delegation poststate");
    }
    assert_eq!(cases.len(), 21);
}
