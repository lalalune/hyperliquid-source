//! Replays the node #115 mode-2 front checks of `0x3c34fd0`
//! (research/work-items/RE-010-node115-delegate-refusal-frontier) through
//! `DelegationState::delegate_or_undelegate_at`: each refusal carries the
//! target's tag and, as the target's write log shows, leaves the state as it
//! was; rows that pass the front checks are not refused by them.

use node115_staking::{
    ActiveValidatorStake, DelegationMode, DelegationState, JailingTime, StakingChain,
    ValidatorDelegationInfo,
};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-010-node115-delegate-refusal-frontier/vectors.tsv"
);
const USER: [u8; 20] = [0x31; 20];
const VALIDATOR: [u8; 20] = [0x61; 20];
const NOW: JailingTime = JailingTime::new(800_000, 100, 0);
const FRONT_TAGS: [u16; 3] = [0x95, 0x9b, 0x10c];

#[test]
fn front_checks_refuse_with_the_target_tag_before_any_write() {
    let mut lines = VECTORS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "scenario\tactive\thistory\tflagword\tprofile\tprofile_index\tprofile_flag\truntime\t\
         runtime_index\truntime_flag\tresult\tout_written\tstate_writes\tevents"
    );
    let (mut refused, mut passed, mut skipped) = (0, 0, 0);
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f[12], "0", "{}: the target wrote state", f[0]);
        let byte = |v: &str| v.parse::<u8>().unwrap();
        // Rust bools hold 0 or 1; raw flag bytes 2 and 0x80 have no model state.
        if byte(f[6]) > 1 || byte(f[9]) > 1 {
            skipped += 1;
            continue;
        }
        // A missing row and an index past the ring length are both "absent".
        let profile = f[4] == "found" && f[5] == "0";
        let runtime = f[7] == "found" && f[8] == "0";
        let mut s = DelegationState {
            native_token_exists: true,
            current_epoch: (f[2] == "row").then_some(7),
            ..Default::default()
        };
        s.user_balances.insert(USER, 1_000);
        if f[1] == "found" {
            s.active_stakes.insert(
                VALIDATOR,
                ActiveValidatorStake {
                    epoch_min_stake: 0,
                    current_stake: 0,
                },
            );
        }
        // The model keeps the profile flag (+0xd0 row, value +0x50) and the
        // runtime flag (+0x288 row, value +0x18) in one entry, present when
        // the +0x288 row is.
        if runtime {
            s.validators.insert(
                VALIDATOR,
                ValidatorDelegationInfo {
                    profile_disabled: profile && byte(f[6]) == 1,
                    delegations_disabled: byte(f[9]) == 1,
                    registered_at: NOW,
                },
            );
        }
        let mode = DelegationMode::Delegate {
            no_lockup: f[3] == "1",
        };
        let before = s.clone();
        let got = s
            .delegate_or_undelegate_at(StakingChain::Mainnet, NOW, USER, VALIDATOR, 500, mode, None)
            .map_err(|e| e.native_tag());
        if f[10] == "front-passed" {
            assert!(
                !matches!(got, Err(tag) if FRONT_TAGS.contains(&tag)),
                "{}: {got:?}",
                f[0]
            );
            passed += 1;
        } else {
            let tag = u16::from_str_radix(f[10].trim_start_matches("0x"), 16).unwrap();
            assert_eq!(got, Err(tag), "{}", f[0]);
            assert_eq!(s, before, "{}: refusal mutated the state", f[0]);
            refused += 1;
        }
    }
    assert_eq!((refused, passed, skipped), (9, 4, 2));
}
