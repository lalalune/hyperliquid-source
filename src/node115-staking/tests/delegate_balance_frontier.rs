//! Replays node #115 `0x3c34fd0` in mode 2 from `0x3c355e1` to the `0x10b`
//! test of `0x4221f40`
//! (research/work-items/RE-010-node115-delegate-balance-frontier) through
//! `DelegationState`: the available amount the target passes at `+0x50`
//! equals `available_to_delegate` (balance minus pending, floored at zero);
//! `0x10b` comes exactly when it is below the amount and leaves the state as
//! it was; rows that pass the test are not refused with `0x10b`. The target
//! may convert the `+0x228` container before it refuses, keeping its rows;
//! the model's `BTreeMap` holds only the rows and has no shape to convert.

use node115_staking::{
    ActiveValidatorStake, DelegationMode, DelegationState, JailingTime, StakingChain,
    ValidatorDelegationInfo,
};

const TABLE: &str = include_str!(
    "../../../research/work-items/RE-010-node115-delegate-balance-frontier/balance.tsv"
);
const USER: [u8; 20] = [0x31; 20];
const VALIDATOR: [u8; 20] = [0x61; 20];
const NOW: JailingTime = JailingTime::new(800_000, 100, 0);
const TAG_INSUFFICIENT_BALANCE: u16 = 0x10b;

fn value(field: &str) -> Option<u64> {
    (field != "-").then(|| field.parse().unwrap())
}

#[test]
fn balance_test_refuses_with_0x10b_exactly_below_the_amount() {
    let mut lines = TABLE.lines();
    assert_eq!(
        lines.next().unwrap(),
        "scenario\tbalance_shape\tbalance_rows\tbalance_head\tuser_balance\tpending_shape\t\
         pending_rows\tuser_pending\tamount\tresult\tavailable\tentry\tbalance_after\t\
         rows_kept\tstate_writes\tevents"
    );
    let (mut refused, mut passed, mut converted) = (0, 0, 0);
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f[13], "yes", "{}: the target changed the rows", f[0]);
        if f[14] != "0" {
            converted += 1;
        }
        let mut s = DelegationState {
            native_token_exists: true,
            current_epoch: Some(7),
            ..Default::default()
        };
        s.active_stakes.insert(
            VALIDATOR,
            ActiveValidatorStake {
                epoch_min_stake: 0,
                current_stake: 0,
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
        if let Some(balance) = value(f[4]) {
            s.user_balances.insert(USER, balance);
        }
        if let Some(pending) = value(f[7]) {
            s.pending_withdrawals.insert(USER, pending);
        }
        let amount = value(f[8]).unwrap();
        assert_eq!(
            s.available_to_delegate(&USER),
            value(f[10]).unwrap(),
            "{}",
            f[0]
        );
        let before = s.clone();
        let mode = DelegationMode::Delegate { no_lockup: false };
        let got = s
            .delegate_or_undelegate_at(
                StakingChain::Mainnet,
                NOW,
                USER,
                VALIDATOR,
                amount,
                mode,
                None,
            )
            .map_err(|e| e.native_tag());
        match f[9] {
            "0x10b" => {
                assert_eq!(got, Err(TAG_INSUFFICIENT_BALANCE), "{}", f[0]);
                assert_eq!(s, before, "{}: refusal mutated the state", f[0]);
                refused += 1;
            }
            "balance-passed" => {
                assert_ne!(got, Err(TAG_INSUFFICIENT_BALANCE), "{}", f[0]);
                passed += 1;
            }
            other => panic!("{}: unexpected result {other}", f[0]),
        }
    }
    assert_eq!((refused, passed, converted), (14, 10, 6));
}
