//! Replays the node #115 TokenDelegate front end `0x2c68bb0` decision table
//! (research/work-items/RE-010-node115-token-delegate-lock-deadline) through
//! `DelegationState::handle_token_delegate`, and pins its self-undelegation
//! lock to the shared deadline behind slot `0x64e7e88`.

use node115_staking::{
    ActiveValidatorStake, DelegationState, EpochMinStake, JailingTime, StakingChain,
    UserDelegation, ValidatorDelegationInfo,
};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-010-node115-token-delegate-lock-deadline/vectors.tsv"
);
const USER: [u8; 20] = [0x31; 20];
const OTHER: [u8; 20] = [0x61; 20];
const REQUIREMENT: u64 = 777_000;
const NOW: JailingTime = JailingTime::new(800_000, 50_000, 600_000);
// 31_557_600 s = 365 days + 21_600 s.
const EQUAL: JailingTime = JailingTime::new(800_000 - 365, 50_000 - 21_600, 600_000);

fn state(registered_at: JailingTime) -> DelegationState {
    let mut s = DelegationState {
        native_token_exists: true,
        current_epoch: Some(3),
        self_delegation_requirement: REQUIREMENT,
        ..Default::default()
    };
    for v in [USER, OTHER] {
        s.active_stakes.insert(
            v,
            ActiveValidatorStake {
                epoch_min_stake: 1_000,
                current_stake: 1_000,
            },
        );
        s.validators.insert(
            v,
            ValidatorDelegationInfo {
                profile_disabled: false,
                delegations_disabled: false,
                registered_at,
            },
        );
        s.user_delegations.entry(USER).or_default().insert(
            v,
            UserDelegation {
                amount: 500,
                locked_until: JailingTime::new(800_000 - 1, 0, 0),
            },
        );
        s.validator_total_delegated.insert(v, 500);
        s.validator_delegators.entry(v).or_default().insert(
            USER,
            EpochMinStake {
                current: 500,
                epoch_min: 500,
                last_epoch: 3,
            },
        );
    }
    s.user_balances.insert(USER, 600);
    s
}

fn registered_for(relation: &str) -> JailingTime {
    let JailingTime {
        major,
        seconds,
        nanos,
    } = EQUAL;
    match relation {
        "equal" => EQUAL,
        "less_nanos" => JailingTime::new(major, seconds, nanos - 1),
        "greater_nanos" => JailingTime::new(major, seconds, nanos + 1),
        "less_seconds" => JailingTime::new(major, seconds - 1, nanos),
        "greater_seconds_high_bit" => JailingTime::new(major, seconds + 1, nanos),
        "less_major" | "negative_major" => JailingTime::new(major - 1, seconds, nanos),
        "greater_major" => JailingTime::new(major + 1, seconds, nanos),
        other => panic!("relation {other}"),
    }
}

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap()
}

#[test]
fn every_interpreted_row_selects_the_same_mode_and_floor() {
    let mut lines = VECTORS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "scenario\tnative\tamount\tundelegate\tself\tregtime\texempt\tdeadline\tdelegate\t\
         out_tag\tout_written\tout_record\tevents"
    );
    let mut floors = [0usize; 2];
    let mut count = 0;
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        let (scenario, out_tag, events) = (f[0], hex(f[9]) as u16, f[12]);
        let mut s = state(registered_for(f[7]));
        s.native_token_exists = hex(f[1]) == 1;
        if f[5] != "0x1a2" {
            s.validators.remove(&USER);
        }
        if f[6] == "1" {
            s.permanent_self_delegation_validators.insert(USER);
        }
        if f[8] == "0x10b" {
            s.user_balances.insert(USER, 499);
        }
        let validator = if f[4] == "1" { USER } else { OTHER };
        let raw: u8 = f[3].parse().unwrap();
        let amount: u64 = f[2].parse().unwrap();
        // The model's own callee answers; the target's stubbed callee answered
        // 0x1a2 except where the row says otherwise.
        let expected = match events.split(';').find_map(|e| e.strip_prefix("delegate:")) {
            None => out_tag,
            Some(call) => {
                let fields: Vec<&str> = call.split(':').collect();
                match (fields[0], fields[1].parse::<u64>().unwrap()) {
                    ("2", 0) => out_tag,
                    ("1", word) => {
                        assert_eq!(word, u64::from(raw));
                        0x1a2
                    }
                    ("0", 0) => {
                        floors[0] += 1;
                        0x1a2
                    }
                    ("0", REQUIREMENT) => {
                        floors[1] += 1;
                        0x145
                    }
                    other => panic!("{scenario}: {other:?}"),
                }
            }
        };
        let got = s
            .handle_token_delegate(StakingChain::Mainnet, NOW, USER, validator, amount, raw)
            .map_or_else(|e| e.native_tag(), |()| 0x1a2);
        assert_eq!(got, expected, "{scenario}");
        count += 1;
    }
    assert_eq!(count, 20);
    // The sixth requirement floor is `self_exempt_expired`: its registration
    // lies 365.25 days and more in the past, so only the permanent
    // self-delegation set (slot 0x64e7e80, lookup 0x243c970) keeps the floor.
    assert_eq!(floors, [5, 6]);
}

#[test]
fn leap_second_registration_uses_the_shared_deadline() {
    // Registered during a leap second at the end of a day: the shared
    // deadline consumes the extra second, so 365.25 days later the lock has
    // expired at .999999999 of second 21_599.
    let registered = JailingTime::new(799_634, 86_399, 1_500_000_000);
    let now = JailingTime::new(800_000, 21_599, 999_999_999);
    let mut s = state(registered);
    for row in s.user_delegations.values_mut().flat_map(|m| m.values_mut()) {
        row.locked_until = JailingTime::new(799_999, 0, 0);
    }
    assert_eq!(
        s.handle_token_delegate(StakingChain::Mainnet, now, USER, USER, 500, 1),
        Ok(())
    );
    // One nanosecond earlier in the same second the lock still holds.
    let mut s = state(registered);
    for row in s.user_delegations.values_mut().flat_map(|m| m.values_mut()) {
        row.locked_until = JailingTime::new(799_999, 0, 0);
    }
    let early = JailingTime::new(800_000, 21_599, 500_000_000);
    assert_eq!(
        s.handle_token_delegate(StakingChain::Mainnet, early, USER, USER, 500, 1)
            .map_err(|e| e.native_tag()),
        Err(0x145)
    );
}
