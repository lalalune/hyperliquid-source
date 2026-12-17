//! Replays node #115 `0x3c34fd0` in mode 2 past the `0x10b` test of
//! `0x4221f40` (research/work-items/RE-010-node115-delegate-commit) through
//! `DelegationState`. Every row the target lets past the test returns `0x1a2`:
//! the debit at `0x4222002` takes the amount from the `+0x228` balance word
//! (not from the available amount), the delegation, the validator total and
//! the delegator's epoch record add it with saturation instead of a refusal,
//! and `0x4225a30` adds it to the active stake.

use std::collections::BTreeMap;

use node115_staking::{
    ActiveValidatorStake, DelegationMode, DelegationState, EpochMinStake, JailingTime,
    StakingChain, UserDelegation, ValidatorDelegationInfo,
};

const TABLE: &str =
    include_str!("../../../research/work-items/RE-010-node115-delegate-commit/commit.tsv");
const USER: [u8; 20] = [0x31; 20];
const VALIDATOR: [u8; 20] = [0x61; 20];
const OTHER: [u8; 20] = [0x70; 20];
// The target's times are chrono-packed; the model counts days. The table
// states locked-until times relative to `now`, which both can express.
const NOW: JailingTime = JailingTime::new(800_000, 3_600, 0);
const OLD: JailingTime = JailingTime::new(799_934, 5, 0);
const EPOCH: u64 = 7;

fn number(field: &str) -> u64 {
    field.parse().unwrap()
}

fn optional(field: &str) -> Option<u64> {
    (field != "-").then(|| number(field))
}

fn chain(field: &str) -> StakingChain {
    match field {
        "0" => StakingChain::Local,
        "1" => StakingChain::Sandbox,
        "2" => StakingChain::Testnet,
        "3" => StakingChain::Mainnet,
        other => panic!("chain {other}"),
    }
}

fn record(field: &str) -> EpochMinStake {
    let words: Vec<u64> = field.split('/').map(number).collect();
    EpochMinStake {
        current: words[0],
        epoch_min: words[1],
        last_epoch: words[2],
    }
}

fn seconds_after_now(time: JailingTime) -> i64 {
    assert_eq!(time.nanos, NOW.nanos);
    (i64::from(time.major) - i64::from(NOW.major)) * 86_400 + i64::from(time.seconds)
        - i64::from(NOW.seconds)
}

fn state(f: &[&str]) -> DelegationState {
    let mut s = DelegationState {
        native_token_exists: true,
        current_epoch: Some(EPOCH),
        ..Default::default()
    };
    s.active_stakes.insert(
        VALIDATOR,
        ActiveValidatorStake {
            epoch_min_stake: 0,
            current_stake: 5_000,
        },
    );
    s.validators.insert(
        VALIDATOR,
        ValidatorDelegationInfo {
            profile_disabled: false,
            delegations_disabled: false,
            registered_at: NOW,
        },
    );
    s.user_balances.insert(USER, number(f[3]));
    if let Some(pending) = optional(f[4]) {
        s.pending_withdrawals.insert(USER, pending);
    }
    let mut delegations = BTreeMap::from([(
        OTHER,
        UserDelegation {
            amount: 77,
            locked_until: OLD,
        },
    )]);
    if let Some((amount, "old")) = f[6].split_once('@') {
        let amount = number(amount);
        delegations.insert(
            VALIDATOR,
            UserDelegation {
                amount,
                locked_until: OLD,
            },
        );
    }
    s.user_delegations.insert(USER, delegations);
    s.validator_total_delegated.insert(VALIDATOR, number(f[8]));
    let mut records = BTreeMap::from([(
        OTHER,
        EpochMinStake {
            current: 9,
            epoch_min: 9,
            last_epoch: 9,
        },
    )]);
    if f[7] != "-" {
        records.insert(USER, record(f[7]));
    }
    s.validator_delegators.insert(VALIDATOR, records);
    s
}

#[test]
fn delegations_that_pass_the_balance_test_commit_without_refusal() {
    let mut lines = TABLE.lines();
    assert_eq!(
        lines.next().unwrap(),
        "scenario\tchain\tno_lockup\tbalance\tpending\tamount\tdelegation\trecord\ttotal\tresult\t\
         reports\tdebit_store\tbalance_after\tdelegation_after\ttotal_after\trecord_after\t\
         active_after\tchanged"
    );
    let (mut replayed, mut contract) = (0, 0);
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f[9], "0x1a2", "{}", f[0]);
        assert_eq!(f[11], "balance_row+0x18", "{}", f[0]);
        if f[0].starts_with("contract_") {
            // 0x4221f40 reached with a balance word below the amount: the
            // caller computes the available amount from that word, so the
            // model's `available_to_delegate` cannot exceed it.
            assert_eq!(f[10], "l1/src/qtys/impl_wei.rs:6:1/0");
            assert_eq!(f[12], "0");
            contract += 1;
            continue;
        }
        let mut s = state(&f);
        assert!(s.available_to_delegate(&USER) <= number(f[3]));
        let mode = DelegationMode::Delegate {
            no_lockup: f[2] == "1",
        };
        let got = s
            .delegate_or_undelegate_at(chain(f[1]), NOW, USER, VALIDATOR, number(f[5]), mode, None)
            .map_err(|e| e.native_tag());
        assert_eq!(got, Ok(()), "{}: the target returns 0x1a2", f[0]);
        assert_eq!(s.user_balances[&USER], number(f[12]), "{}: balance", f[0]);
        let (amount, when) = f[13].split_once('@').unwrap();
        let delegation = &s.user_delegations[&USER][&VALIDATOR];
        assert_eq!(delegation.amount, number(amount), "{}: delegation", f[0]);
        match when {
            "now" => assert_eq!(delegation.locked_until, NOW, "{}", f[0]),
            "old" => assert_eq!(delegation.locked_until, OLD, "{}", f[0]),
            later => {
                let seconds = later
                    .strip_prefix("now+")
                    .unwrap()
                    .strip_suffix('s')
                    .unwrap();
                assert_eq!(
                    seconds_after_now(delegation.locked_until),
                    seconds.parse::<i64>().unwrap(),
                    "{}: locked until",
                    f[0]
                );
            }
        }
        assert_eq!(
            s.validator_total_delegated[&VALIDATOR],
            number(f[14]),
            "{}: total",
            f[0]
        );
        assert_eq!(
            s.validator_delegators[&VALIDATOR][&USER],
            record(f[15]),
            "{}: record",
            f[0]
        );
        let (minimum, current) = f[16].split_once('/').unwrap();
        assert_eq!(
            s.active_stakes[&VALIDATOR],
            ActiveValidatorStake {
                epoch_min_stake: number(minimum),
                current_stake: number(current),
            },
            "{}: active stake",
            f[0]
        );
        assert_eq!(s.user_delegations[&USER][&OTHER].amount, 77, "{}", f[0]);
        assert_eq!(
            s.validator_delegators[&VALIDATOR][&OTHER],
            record("9/9/9"),
            "{}",
            f[0]
        );
        assert_eq!(s.add_overflow_alerts, 0, "{}", f[0]);
        replayed += 1;
    }
    assert_eq!((replayed, contract), (13, 1));
}
